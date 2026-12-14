/**
 * Lightweight, offline SPDX license *expression syntax* check (no license-list lookup).
 * Accepts `MIT`, `Apache-2.0 OR MIT`, `(MIT AND BSD-3-Clause)`, `GPL-2.0-only WITH Classpath-exception-2.0`,
 * `LicenseRef-foo`. Rejects free text such as `SEE LICENSE IN LICENSE.md`, `UNLICENSED`, and comma lists.
 */
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9.-]*\+?$/;

export function isSpdxExpressionSyntax(raw: string): boolean {
  const input = raw.trim();
  if (!input || input.toUpperCase() === 'UNLICENSED' || input.toUpperCase() === 'NONE') {
    return false;
  }
  const tokens = input.replace(/\(/g, ' ( ').replace(/\)/g, ' ) ').split(/\s+/).filter(Boolean);
  let pos = 0;

  const isOp = (t: string | undefined): boolean => t === 'AND' || t === 'OR' || t === 'WITH';

  const parseSimple = (): boolean => {
    const t = tokens[pos];
    if (t === undefined || isOp(t) || t === ')') return false;
    if (t === '(') {
      pos++;
      if (!parseExpr()) return false;
      if (tokens[pos] !== ')') return false;
      pos++;
      return true;
    }
    if (!ID_RE.test(t)) return false;
    pos++;
    if (tokens[pos] === 'WITH') {
      pos++;
      const ex = tokens[pos];
      if (ex === undefined || isOp(ex) || !ID_RE.test(ex)) return false;
      pos++;
    }
    return true;
  };

  const parseExpr = (): boolean => {
    if (!parseSimple()) return false;
    while (tokens[pos] === 'AND' || tokens[pos] === 'OR') {
      pos++;
      if (!parseSimple()) return false;
    }
    return true;
  };

  return parseExpr() && pos === tokens.length;
}

/** Splits a comma-separated list of single SPDX ids (the form produced by deps.dev enrichment). */
export function splitSpdxIdList(raw: string): string[] | undefined {
  if (!raw.includes(',')) return undefined;
  const parts = raw.split(',').map((p) => p.trim());
  if (parts.length < 2 || parts.some((p) => !ID_RE.test(p) || /^(AND|OR|WITH)$/.test(p))) {
    return undefined;
  }
  return parts;
}

/** True when the license string is either a valid SPDX expression or a list of valid SPDX ids. */
export function isSpdxLicenseValue(raw: string): boolean {
  return isSpdxExpressionSyntax(raw) || splitSpdxIdList(raw) !== undefined;
}
