import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import {
  Check,
  CheckCircle2,
  ChevronRight,
  Copy,
  Download,
  Link2,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import type { DependencyGraph, VulnerabilityFinding } from '../core/types';
import {
  exportCycloneDxSbom,
  exportCycloneDxVex,
} from '../core/compliance/cyclonedxExporter';
import {
  copyTextToClipboard,
  getHighestSeverity,
  SEVERITY_META,
} from './uiHelpers';

export interface SbomVexStudioProps {
  graph: DependencyGraph;
  findings: VulnerabilityFinding[];
  sbomCreator: string;
  onChangeSbomCreator: (value: string) => void;
  onDownloadSbom: () => void;
  onDownloadVex: () => void;
  onNotify: (
    title: string,
    detail?: string,
    tone?: 'neutral' | 'success' | 'warning' | 'danger',
  ) => void;
}

interface LineBlockRange {
  startLine: number;
  endLine: number;
  refLine: number;
}

const LINE_HEIGHT_PX = 20;
const VIRTUALIZE_THRESHOLD = 600;
const OVERSCAN_LINES = 30;

function createSessionSerial(): string {
  const cryptoObj = globalThis.crypto;
  if (cryptoObj && typeof cryptoObj.randomUUID === 'function') {
    return `urn:uuid:${cryptoObj.randomUUID()}`;
  }
  return 'urn:uuid:00000000-0000-4000-8000-000000000001';
}

function indexSbomBomRefBlocks(lines: string[]): {
  blocksByRef: Map<string, LineBlockRange>;
  orderedRefs: string[];
} {
  const blocksByRef = new Map<string, LineBlockRange>();
  const orderedRefs: string[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const match = /^\s{6}"bom-ref":\s*"([^"]+)"/.exec(line);
    if (!match) continue;
    const bomRef = match[1]!;

    let startLine = i;
    for (let j = i - 1; j >= Math.max(0, i - 3); j--) {
      if (/^\s{4}\{$/.test(lines[j]!)) {
        startLine = j;
        break;
      }
    }

    let endLine = i;
    for (let j = i + 1; j < lines.length; j++) {
      if (/^\s{4}\},?$/.test(lines[j]!)) {
        endLine = j;
        break;
      }
    }

    blocksByRef.set(bomRef, { startLine, endLine, refLine: i });
    orderedRefs.push(bomRef);
  }

  return { blocksByRef, orderedRefs };
}

function indexVexAffectsRefs(lines: string[]): {
  blocksByRef: Map<string, LineBlockRange[]>;
  lineToRef: Map<number, string>;
} {
  const blocksByRef = new Map<string, LineBlockRange[]>();
  const lineToRef = new Map<number, string>();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const match = /^\s{10}"ref":\s*"([^"]+)"/.exec(line);
    if (!match) continue;
    const rawRef = match[1]!;
    const hashIdx = rawRef.indexOf('#');
    const bomRef =
      hashIdx !== -1 ? decodeURIComponent(rawRef.slice(hashIdx + 1)) : rawRef;
    lineToRef.set(i, bomRef);

    let startLine = i;
    for (let j = i - 1; j >= 0; j--) {
      if (/^\s{4}\{$/.test(lines[j]!)) {
        startLine = j;
        break;
      }
    }

    let endLine = i;
    for (let j = i + 1; j < lines.length; j++) {
      if (/^\s{4}\},?$/.test(lines[j]!)) {
        endLine = j;
        break;
      }
    }

    const existing = blocksByRef.get(bomRef);
    const range = { startLine, endLine, refLine: i };
    if (existing) existing.push(range);
    else blocksByRef.set(bomRef, [range]);
  }

  return { blocksByRef, lineToRef };
}

function highlightSearchText(
  text: string,
  queryLower: string,
  baseClass: string,
): ReactNode {
  if (!queryLower) {
    return <span className={baseClass}>{text}</span>;
  }

  const lower = text.toLowerCase();
  if (!lower.includes(queryLower)) {
    return <span className={baseClass}>{text}</span>;
  }

  const parts: ReactNode[] = [];
  let cursor = 0;
  let keyIdx = 0;
  while (cursor < text.length) {
    const hit = lower.indexOf(queryLower, cursor);
    if (hit === -1) {
      parts.push(
        <span key={keyIdx++} className={baseClass}>
          {text.slice(cursor)}
        </span>,
      );
      break;
    }
    if (hit > cursor) {
      parts.push(
        <span key={keyIdx++} className={baseClass}>
          {text.slice(cursor, hit)}
        </span>,
      );
    }
    parts.push(
      <mark
        key={keyIdx++}
        className="rounded-[2px] bg-[#eab308]/30 px-0.5 text-[#fef08a]"
      >
        {text.slice(hit, hit + queryLower.length)}
      </mark>,
    );
    cursor = hit + queryLower.length;
  }
  return <>{parts}</>;
}

const JSON_LINE_RE =
  /^(\s*)(?:("(?:[^"\\]|\\.)*")(\s*:\s*))?(.*)$/;

function renderHighlightedJsonLine(
  line: string,
  queryLower: string,
  isBsiProp: boolean,
): ReactNode {
  const match = JSON_LINE_RE.exec(line);
  if (!match) {
    return highlightSearchText(line, queryLower, 'text-[#d1d5db]');
  }

  const indent = match[1] ?? '';
  const keyToken = match[2];
  const colonToken = match[3];
  const rest = match[4] ?? '';

  let valueNode: ReactNode = null;
  if (rest.length > 0) {
    const trimmed = rest.trimEnd();
    const trailingComma = trimmed.endsWith(',') ? ',' : '';
    const core = trailingComma ? trimmed.slice(0, -1) : trimmed;

    let valueClass = 'text-[#6b7280]';
    if (core.startsWith('"') && core.endsWith('"')) {
      valueClass = isBsiProp ? 'text-[#2dd4bf]' : 'text-[#a7f3d0]';
    } else if (/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(core)) {
      valueClass = 'text-[#fcd34d]';
    } else if (core === 'true' || core === 'false' || core === 'null') {
      valueClass = 'text-[#f9a8d4]';
    } else if (core === '{' || core === '}' || core === '[' || core === ']') {
      valueClass = 'text-[#6b7280]';
    }

    valueNode = (
      <>
        {highlightSearchText(core, queryLower, valueClass)}
        {trailingComma && <span className="text-[#6b7280]">,</span>}
      </>
    );
  }

  return (
    <>
      <span>{indent}</span>
      {keyToken && (
        <>
          {highlightSearchText(keyToken, queryLower, 'text-[#93c5fd]')}
          <span className="text-[#6b7280]">{colonToken}</span>
        </>
      )}
      {valueNode}
    </>
  );
}

interface JsonPaneProps {
  title: string;
  subtitle: string;
  lines: string[];
  searchQueryLower: string;
  activeRange: LineBlockRange | null;
  lineToClickRef?: Map<number, string>;
  onClickRef?: (bomRef: string) => void;
  scrollTargetLine: number | null;
  scrollNonce: number;
}

function JsonCodePane({
  title,
  subtitle,
  lines,
  searchQueryLower,
  activeRange,
  lineToClickRef,
  onClickRef,
  scrollTargetLine,
  scrollNonce,
}: JsonPaneProps) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(640);

  const shouldVirtualize = lines.length > VIRTUALIZE_THRESHOLD;

  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const updateHeight = () => {
      setViewportHeight(el.clientHeight || 640);
    };
    updateHeight();

    if (typeof ResizeObserver !== 'undefined') {
      const ro = new ResizeObserver(updateHeight);
      ro.observe(el);
      return () => ro.disconnect();
    }
    window.addEventListener('resize', updateHeight);
    return () => window.removeEventListener('resize', updateHeight);
  }, []);

  useEffect(() => {
    const el = scrollRef.current;
    if (!el || scrollTargetLine === null) return;
    const targetTop = Math.max(
      0,
      scrollTargetLine * LINE_HEIGHT_PX - Math.floor(el.clientHeight * 0.25),
    );
    el.scrollTo({ top: targetTop, behavior: 'smooth' });
  }, [scrollTargetLine, scrollNonce]);

  const { startIdx, endIdx } = useMemo(() => {
    if (!shouldVirtualize) {
      return { startIdx: 0, endIdx: lines.length };
    }
    const visibleStart = Math.floor(scrollTop / LINE_HEIGHT_PX);
    const visibleCount = Math.ceil(viewportHeight / LINE_HEIGHT_PX);
    return {
      startIdx: Math.max(0, visibleStart - OVERSCAN_LINES),
      endIdx: Math.min(
        lines.length,
        visibleStart + visibleCount + OVERSCAN_LINES,
      ),
    };
  }, [lines.length, scrollTop, shouldVirtualize, viewportHeight]);

  const totalHeight = lines.length * LINE_HEIGHT_PX;
  const topOffset = startIdx * LINE_HEIGHT_PX;
  const visibleSlice = lines.slice(startIdx, endIdx);

  return (
    <div className="flex h-full min-h-0 flex-col overflow-hidden bg-[#08090c]">
      <div className="flex shrink-0 items-center justify-between gap-2 border-b border-white/[0.08] bg-[#0d0f14] px-3 py-2">
        <div className="flex min-w-0 items-center gap-2">
          <span className="font-display text-xs font-semibold text-[#f4f5f7]">
            {title}
          </span>
          <span className="truncate font-mono text-[10px] text-[#6b7280]">
            {subtitle}
          </span>
        </div>
        <span className="shrink-0 font-mono text-[10px] tabular text-[#6b7280]">
          {lines.length} lines
        </span>
      </div>

      <div
        ref={scrollRef}
        onScroll={(e) => {
          if (shouldVirtualize) {
            setScrollTop(e.currentTarget.scrollTop);
          }
        }}
        className="min-h-0 flex-1 overflow-auto font-mono text-[11px] leading-5"
      >
        <div
          className="relative min-w-max"
          style={shouldVirtualize ? { height: `${totalHeight}px` } : undefined}
        >
          <div
            style={
              shouldVirtualize
                ? {
                    position: 'absolute',
                    top: `${topOffset}px`,
                    left: 0,
                    right: 0,
                  }
                : undefined
            }
          >
            {visibleSlice.map((line, offset) => {
              const lineIdx = startIdx + offset;
              const isActiveBlock =
                activeRange !== null &&
                lineIdx >= activeRange.startLine &&
                lineIdx <= activeRange.endLine;
              const isRefLine = activeRange?.refLine === lineIdx;
              const isBsiProp = line.includes('"bsi:component:');
              const hasSearchHit =
                searchQueryLower.length > 0 &&
                line.toLowerCase().includes(searchQueryLower);
              const clickableRef = lineToClickRef?.get(lineIdx);

              return (
                <div
                  key={lineIdx}
                  onClick={
                    clickableRef && onClickRef
                      ? () => onClickRef(clickableRef)
                      : undefined
                  }
                  title={
                    clickableRef
                      ? `Jump to ${clickableRef} in SBOM`
                      : undefined
                  }
                  className={`flex h-5 items-center whitespace-pre pr-4 ${
                    isActiveBlock
                      ? 'border-l-2 border-[#2dd4bf] bg-[#2dd4bf]/[0.09]'
                      : isBsiProp
                        ? 'border-l-2 border-[#2dd4bf]/60 bg-[#2dd4bf]/[0.04]'
                        : hasSearchHit
                          ? 'border-l-2 border-[#eab308]/60 bg-[#eab308]/[0.06]'
                          : 'border-l-2 border-transparent hover:bg-white/[0.02]'
                  } ${clickableRef ? 'cursor-pointer hover:bg-[#2dd4bf]/[0.12]' : ''}`}
                >
                  <span
                    className={`w-12 shrink-0 select-none pr-3 text-right text-[10px] tabular ${
                      isRefLine
                        ? 'font-semibold text-[#2dd4bf]'
                        : 'text-[#4b5563]'
                    }`}
                  >
                    {lineIdx + 1}
                  </span>
                  <code className="flex-1">
                    {renderHighlightedJsonLine(
                      line,
                      searchQueryLower,
                      isBsiProp,
                    )}
                  </code>
                  {clickableRef && (
                    <span className="ml-3 inline-flex items-center gap-0.5 rounded border border-[#2dd4bf]/30 bg-[#2dd4bf]/10 px-1.5 py-0 font-mono text-[9px] text-[#2dd4bf]">
                      <Link2 className="h-2.5 w-2.5" />
                      <span>Locate in SBOM</span>
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}

export function SbomVexStudio({
  graph,
  findings,
  sbomCreator,
  onChangeSbomCreator,
  onDownloadSbom,
  onDownloadVex,
  onNotify,
}: SbomVexStudioProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [activeBomRef, setActiveBomRef] = useState<string | null>(null);
  const [jumpNonce, setJumpNonce] = useState(0);
  const [mobilePane, setMobilePane] = useState<'sbom' | 'vex'>('sbom');
  const [copiedTarget, setCopiedTarget] = useState<'sbom' | 'vex' | null>(null);
  const [searchCursorIdx, setSearchCursorIdx] = useState(0);

  const sessionMeta = useMemo(
    () => ({
      timestampUtc: new Date().toISOString(),
      sbomSerial: createSessionSerial(),
      vexSerial: createSessionSerial(),
    }),
    // Intentionally reset per graph instance so typing creator doesn't flicker UUIDs
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [graph],
  );

  const creator = sbomCreator.trim() || undefined;

  const sbomDoc = useMemo(
    () =>
      exportCycloneDxSbom(graph, {
        creator,
        timestampUtc: sessionMeta.timestampUtc,
        serialNumber: sessionMeta.sbomSerial,
      }),
    [creator, graph, sessionMeta],
  );

  const vexDoc = useMemo(
    () =>
      exportCycloneDxVex(graph, findings, {
        creator,
        timestampUtc: sessionMeta.timestampUtc,
        serialNumber: sessionMeta.vexSerial,
        sbomSerialNumber: sessionMeta.sbomSerial,
      }),
    [creator, findings, graph, sessionMeta],
  );

  const sbomHasVulnerabilitiesKey = 'vulnerabilities' in sbomDoc;

  const sbomJson = useMemo(() => JSON.stringify(sbomDoc, null, 2), [sbomDoc]);
  const vexJson = useMemo(() => JSON.stringify(vexDoc, null, 2), [vexDoc]);

  const sbomLines = useMemo(() => sbomJson.split('\n'), [sbomJson]);
  const vexLines = useMemo(() => vexJson.split('\n'), [vexJson]);

  const sbomIndex = useMemo(
    () => indexSbomBomRefBlocks(sbomLines),
    [sbomLines],
  );
  const vexIndex = useMemo(() => indexVexAffectsRefs(vexLines), [vexLines]);

  const queryLower = searchQuery.trim().toLowerCase();

  const sbomSearchHits = useMemo(() => {
    if (!queryLower) return [];
    const hits: number[] = [];
    for (let i = 0; i < sbomLines.length; i++) {
      if (sbomLines[i]!.toLowerCase().includes(queryLower)) hits.push(i);
    }
    return hits;
  }, [queryLower, sbomLines]);

  const vexSearchHits = useMemo(() => {
    if (!queryLower) return [];
    const hits: number[] = [];
    for (let i = 0; i < vexLines.length; i++) {
      if (vexLines[i]!.toLowerCase().includes(queryLower)) hits.push(i);
    }
    return hits;
  }, [queryLower, vexLines]);

  const totalSearchHits = sbomSearchHits.length + vexSearchHits.length;

  useEffect(() => {
    setSearchCursorIdx(0);
  }, [queryLower]);

  const crossLinkPills = useMemo(() => {
    if (findings.length > 0) {
      const grouped = new Map<
        string,
        { purl: string; label: string; findings: VulnerabilityFinding[] }
      >();
      const nodeMap = new Map(graph.nodes.map((n) => [n.id, n]));
      for (const f of findings) {
        const node = nodeMap.get(f.packagePurl);
        const label = node ? `${node.name}@${node.version}` : f.packagePurl;
        const existing = grouped.get(f.packagePurl);
        if (existing) {
          existing.findings.push(f);
        } else {
          grouped.set(f.packagePurl, {
            purl: f.packagePurl,
            label,
            findings: [f],
          });
        }
      }
      return Array.from(grouped.values());
    }
    return [];
  }, [findings, graph.nodes]);

  const componentQuickRefs = useMemo(() => {
    const direct = graph.nodes.filter((n) => n.isDirect);
    const rest = graph.nodes.filter((n) => !n.isDirect);
    return [...direct, ...rest].slice(0, 12);
  }, [graph.nodes]);

  const jumpToBomRef = useCallback((bomRef: string) => {
    setActiveBomRef(bomRef);
    setJumpNonce((n) => n + 1);
    setMobilePane('sbom');
  }, []);

  const activeSbomRange = useMemo(
    () => (activeBomRef ? sbomIndex.blocksByRef.get(activeBomRef) ?? null : null),
    [activeBomRef, sbomIndex.blocksByRef],
  );

  const activeVexRange = useMemo(() => {
    if (!activeBomRef) return null;
    const list = vexIndex.blocksByRef.get(activeBomRef);
    return list && list.length > 0 ? list[0]! : null;
  }, [activeBomRef, vexIndex.blocksByRef]);

  const [sbomScrollLine, setSbomScrollLine] = useState<number | null>(null);
  const [vexScrollLine, setVexScrollLine] = useState<number | null>(null);

  useEffect(() => {
    if (!activeBomRef) return;
    if (activeSbomRange) {
      setSbomScrollLine(activeSbomRange.startLine);
    }
    if (activeVexRange) {
      setVexScrollLine(activeVexRange.startLine);
    }
  }, [activeBomRef, activeSbomRange, activeVexRange, jumpNonce]);

  const handleNextSearchHit = useCallback(() => {
    if (sbomSearchHits.length === 0) return;
    const idx = searchCursorIdx % sbomSearchHits.length;
    setSbomScrollLine(sbomSearchHits[idx]!);
    setJumpNonce((n) => n + 1);
    setSearchCursorIdx((c) => c + 1);
  }, [sbomSearchHits, searchCursorIdx]);

  const handleCopy = useCallback(
    async (target: 'sbom' | 'vex') => {
      const payload = target === 'sbom' ? sbomJson : vexJson;
      const ok = await copyTextToClipboard(payload);
      if (ok) {
        setCopiedTarget(target);
        window.setTimeout(() => {
          setCopiedTarget((curr) => (curr === target ? null : curr));
        }, 1800);
        onNotify(
          target === 'sbom'
            ? 'Copied CycloneDX 1.6 SBOM JSON'
            : 'Copied CycloneDX 1.6 VEX JSON',
          target === 'sbom'
            ? `${graph.nodes.length} components · 'vulnerabilities' omitted per §8.1.14`
            : `${findings.length} advisories linked via bom-ref`,
          'success',
        );
      } else {
        onNotify(
          'Clipboard copy unavailable',
          'Use the Download button to export the JSON file.',
          'warning',
        );
      }
    },
    [findings.length, graph.nodes.length, onNotify, sbomJson, vexJson],
  );

  return (
    <div className="flex h-full min-h-0 w-full flex-col overflow-hidden bg-[#08090c] text-[#f4f5f7]">
      {/* Top Studio Toolbar */}
      <header className="flex shrink-0 flex-col gap-2.5 border-b border-white/[0.08] bg-[#0d0f14] px-3 py-2.5 sm:px-4">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="font-display text-sm font-semibold tracking-tight text-[#f4f5f7]">
              SBOM / VEX Studio
            </h1>

            {/* Live BSI §8.1.14 assertion chip */}
            <span
              className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[10px] font-medium ${
                !sbomHasVulnerabilitiesKey
                  ? 'border-[#34d399]/30 bg-[#34d399]/10 text-[#6ee7b7]'
                  : 'border-[#f43f5e]/40 bg-[#f43f5e]/15 text-[#fda4af]'
              }`}
            >
              <ShieldCheck className="h-3 w-3 shrink-0" />
              <span>
                {!sbomHasVulnerabilitiesKey ? '✓' : '✕'} &apos;vulnerabilities&apos;
                in sbom === {String(sbomHasVulnerabilitiesKey)}
              </span>
            </span>
          </div>

          {/* Copy & Download Actions */}
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => void handleCopy('sbom')}
              className="inline-flex items-center gap-1 rounded border border-white/[0.1] bg-[#12151c] px-2 py-1 font-mono text-[11px] text-[#d1d5db] transition hover:border-white/[0.2] hover:bg-[#181c26] hover:text-[#f4f5f7]"
            >
              {copiedTarget === 'sbom' ? (
                <Check className="h-3 w-3 text-[#34d399]" />
              ) : (
                <Copy className="h-3 w-3 text-[#9ca3af]" />
              )}
              <span>Copy SBOM</span>
            </button>

            <button
              type="button"
              onClick={onDownloadSbom}
              className="inline-flex items-center gap-1 rounded bg-[#f4f5f7] px-2.5 py-1 font-mono text-[11px] font-semibold text-[#08090c] transition hover:bg-white"
            >
              <Download className="h-3 w-3" />
              <span>Download SBOM</span>
            </button>

            <button
              type="button"
              onClick={() => void handleCopy('vex')}
              className="inline-flex items-center gap-1 rounded border border-white/[0.1] bg-[#12151c] px-2 py-1 font-mono text-[11px] text-[#d1d5db] transition hover:border-white/[0.2] hover:bg-[#181c26] hover:text-[#f4f5f7]"
            >
              {copiedTarget === 'vex' ? (
                <Check className="h-3 w-3 text-[#34d399]" />
              ) : (
                <Copy className="h-3 w-3 text-[#9ca3af]" />
              )}
              <span>Copy VEX</span>
            </button>

            <button
              type="button"
              onClick={onDownloadVex}
              className="inline-flex items-center gap-1 rounded border border-white/[0.12] bg-[#12151c] px-2.5 py-1 font-mono text-[11px] font-medium text-[#f4f5f7] transition hover:border-white/[0.22] hover:bg-[#181c26]"
            >
              <Download className="h-3 w-3 text-[#eab308]" />
              <span>Download VEX</span>
            </button>
          </div>
        </div>

        {/* Synced SBOM-Creator & Search Row */}
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex min-w-0 flex-1 items-center gap-2 sm:max-w-md">
            <label
              htmlFor="studio-sbom-creator"
              className="shrink-0 font-mono text-[10px] uppercase tracking-[0.06em] text-[#9ca3af]"
            >
              SBOM-Creator
            </label>
            <input
              id="studio-sbom-creator"
              type="text"
              value={sbomCreator}
              onChange={(e) => onChangeSbomCreator(e.target.value)}
              placeholder="security@example.org (updates metadata.authors live)"
              className="min-w-0 flex-1 rounded border border-white/[0.1] bg-[#08090c] px-2.5 py-1 font-mono text-[11px] text-[#f4f5f7] placeholder:text-[#6b7280] focus:border-[#2dd4bf]/60 focus:outline-none"
            />
          </div>

          <div className="flex items-center gap-2">
            <div className="relative min-w-0 flex-1 sm:w-64">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#6b7280]" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && sbomSearchHits.length > 0) {
                    e.preventDefault();
                    handleNextSearchHit();
                  }
                }}
                placeholder="Filter / highlight JSON..."
                aria-label="Search SBOM and VEX JSON"
                className="w-full rounded border border-white/[0.1] bg-[#08090c] py-1 pl-8 pr-7 font-mono text-[11px] text-[#f4f5f7] placeholder:text-[#6b7280] focus:border-[#2dd4bf]/60 focus:outline-none"
              />
              {searchQuery.length > 0 && (
                <button
                  type="button"
                  onClick={() => setSearchQuery('')}
                  aria-label="Clear JSON search"
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-[#6b7280] hover:text-[#f4f5f7]"
                >
                  <X className="h-3 w-3" />
                </button>
              )}
            </div>

            {queryLower.length > 0 && (
              <button
                type="button"
                onClick={handleNextSearchHit}
                disabled={sbomSearchHits.length === 0}
                className="inline-flex shrink-0 items-center gap-1 rounded border border-white/[0.1] bg-[#12151c] px-2 py-1 font-mono text-[10px] tabular text-[#d1d5db] transition hover:border-white/[0.2] disabled:opacity-45"
              >
                <span>{totalSearchHits} hits</span>
                {sbomSearchHits.length > 0 && (
                  <ChevronRight className="h-3 w-3 text-[#2dd4bf]" />
                )}
              </button>
            )}
          </div>
        </div>
      </header>

      {/* Interactive bom-ref Cross-Link Bar */}
      <section
        aria-label="Interactive bom-ref cross-link bar"
        className="flex shrink-0 flex-wrap items-center gap-1.5 border-b border-white/[0.08] bg-[#08090c] px-3 py-2 sm:px-4"
      >
        <div className="mr-1 flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.06em] text-[#9ca3af]">
          <Link2 className="h-3.5 w-3.5 text-[#2dd4bf]" />
          <span>
            {crossLinkPills.length > 0
              ? 'VEX affects[].ref → SBOM bom-ref'
              : 'Component bom-ref jump'}
          </span>
        </div>

        {crossLinkPills.length > 0 ? (
          crossLinkPills.map((group) => {
            const highest = getHighestSeverity(group.findings);
            const isActive = activeBomRef === group.purl;
            const firstId = group.findings[0]?.canonicalId ?? 'VEX';
            return (
              <button
                key={group.purl}
                type="button"
                onClick={() => jumpToBomRef(group.purl)}
                className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[10px] transition ${
                  isActive
                    ? 'border-[#2dd4bf]/60 bg-[#2dd4bf]/12 text-[#f4f5f7]'
                    : 'border-white/[0.08] bg-[#12151c] text-[#d1d5db] hover:border-white/[0.2] hover:bg-[#181c26]'
                }`}
              >
                {highest && (
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${SEVERITY_META[highest].dotClass}`}
                  />
                )}
                <span className="font-semibold">{firstId}</span>
                {group.findings.length > 1 && (
                  <span className="text-[#9ca3af]">
                    +{group.findings.length - 1}
                  </span>
                )}
                <span className="text-[#6b7280]">→</span>
                <span className="max-w-[160px] truncate text-[#2dd4bf]">
                  {group.label}
                </span>
              </button>
            );
          })
        ) : (
          <>
            {componentQuickRefs.map((node) => {
              const isActive = activeBomRef === node.id;
              return (
                <button
                  key={node.id}
                  type="button"
                  onClick={() => jumpToBomRef(node.id)}
                  className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[10px] transition ${
                    isActive
                      ? 'border-[#2dd4bf]/60 bg-[#2dd4bf]/12 text-[#f4f5f7]'
                      : 'border-white/[0.08] bg-[#12151c] text-[#9ca3af] hover:border-white/[0.2] hover:text-[#f4f5f7]'
                  }`}
                >
                  <CheckCircle2 className="h-2.5 w-2.5 text-[#2dd4bf]" />
                  <span>
                    {node.name}@{node.version}
                  </span>
                </button>
              );
            })}
            <span className="font-mono text-[10px] text-[#6b7280]">
              · 0 VEX entries (run OSV Scan to populate affects[].ref links)
            </span>
          </>
        )}

        {activeBomRef && (
          <button
            type="button"
            onClick={() => setActiveBomRef(null)}
            className="ml-auto inline-flex items-center gap-1 font-mono text-[10px] text-[#9ca3af] hover:text-[#f4f5f7]"
          >
            <span>Clear focus</span>
            <X className="h-3 w-3" />
          </button>
        )}
      </section>

      {/* Mobile Pane Switcher (<lg) */}
      <div className="grid shrink-0 grid-cols-2 divide-x divide-white/[0.08] border-b border-white/[0.08] bg-[#0d0f14] lg:hidden">
        <button
          type="button"
          onClick={() => setMobilePane('sbom')}
          className={`py-2 font-mono text-[11px] font-medium transition ${
            mobilePane === 'sbom'
              ? 'border-b-2 border-[#2dd4bf] bg-[#12151c] text-[#f4f5f7]'
              : 'text-[#9ca3af]'
          }`}
        >
          SBOM · CycloneDX 1.6
        </button>
        <button
          type="button"
          onClick={() => setMobilePane('vex')}
          className={`py-2 font-mono text-[11px] font-medium transition ${
            mobilePane === 'vex'
              ? 'border-b-2 border-[#2dd4bf] bg-[#12151c] text-[#f4f5f7]'
              : 'text-[#9ca3af]'
          }`}
        >
          Separate VEX ({findings.length})
        </button>
      </div>

      {/* Split-Pane Live JSON Viewers */}
      <div className="grid min-h-0 flex-1 grid-cols-1 overflow-hidden lg:grid-cols-2 lg:divide-x lg:divide-white/[0.08]">
        <div
          className={`min-h-0 overflow-hidden ${
            mobilePane === 'sbom' ? 'flex flex-col' : 'hidden lg:flex lg:flex-col'
          }`}
        >
          <JsonCodePane
            title="CycloneDX 1.6 SBOM"
            subtitle={`${graph.nodes.length} components · 0 vulnerabilities`}
            lines={sbomLines}
            searchQueryLower={queryLower}
            activeRange={activeSbomRange}
            scrollTargetLine={sbomScrollLine}
            scrollNonce={jumpNonce}
          />
        </div>

        <div
          className={`min-h-0 overflow-hidden ${
            mobilePane === 'vex' ? 'flex flex-col' : 'hidden lg:flex lg:flex-col'
          }`}
        >
          <JsonCodePane
            title="Separate CycloneDX 1.6 VEX (§8.1.14)"
            subtitle={`${findings.length} advisories · click affects[].ref to locate in SBOM`}
            lines={vexLines}
            searchQueryLower={queryLower}
            activeRange={activeVexRange}
            lineToClickRef={vexIndex.lineToRef}
            onClickRef={jumpToBomRef}
            scrollTargetLine={vexScrollLine}
            scrollNonce={jumpNonce}
          />
        </div>
      </div>
    </div>
  );
}
