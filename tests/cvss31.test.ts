import { describe, expect, it } from 'vitest';
import {
  calculateCvss31BaseScore,
  roundUpCvss31,
  scoreToSeverity,
} from '../src/core/security/cvss31';

describe('FIRST CVSS v3.1 Base Score calculator', () => {
  it('computes exact official FIRST CVSS v3.1 Base Scores', () => {
    const critical = calculateCvss31BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
    expect(critical).toBeDefined();
    expect(critical?.baseScore).toBe(9.8);
    expect(critical?.severity).toBe('CRITICAL');

    const mediumScopeChanged = calculateCvss31BaseScore(
      'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
    );
    expect(mediumScopeChanged).toBeDefined();
    expect(mediumScopeChanged?.baseScore).toBe(6.1);
    expect(mediumScopeChanged?.severity).toBe('MEDIUM');

    const low = calculateCvss31BaseScore('CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N');
    expect(low).toBeDefined();
    expect(low?.baseScore).toBe(3.7);
    expect(low?.severity).toBe('LOW');
  });

  it('applies Scope Changed PR weights accurately', () => {
    // S:C with PR:L (0.68) and full impact -> 9.9 CRITICAL
    const prLowChanged = calculateCvss31BaseScore(
      'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
    );
    expect(prLowChanged?.baseScore).toBe(9.9);
    expect(prLowChanged?.severity).toBe('CRITICAL');

    // S:C with PR:H (0.50) and full impact -> 9.1 CRITICAL
    const prHighChanged = calculateCvss31BaseScore(
      'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H',
    );
    expect(prHighChanged?.baseScore).toBe(9.1);
    expect(prHighChanged?.severity).toBe('CRITICAL');
  });

  it('implements integer-scaled FIRST Appendix A Roundup avoiding IEEE-754 floating-point bugs', () => {
    // Exact integer tenths stay unchanged
    expect(roundUpCvss31(4.0)).toBe(4.0);
    expect(roundUpCvss31(0.0)).toBe(0.0);
    expect(roundUpCvss31(10.0)).toBe(10.0);

    // Sub-1e-5 floating-point noise rounds cleanly to 4.0 / 0.3 / 3.3 (NOT 4.1 / 0.4 / 3.4!)
    expect(roundUpCvss31(4.000004)).toBe(4.0);
    expect(roundUpCvss31(0.1 + 0.2)).toBe(0.3);
    expect(roundUpCvss31(1.1 + 2.2)).toBe(3.3);

    // Genuine values above the 1e-5 precision threshold round up to the next tenth
    expect(roundUpCvss31(4.00001)).toBe(4.1);
    expect(roundUpCvss31(4.02)).toBe(4.1);
    expect(roundUpCvss31(9.91)).toBe(10.0);
  });

  it('returns 0 (NONE) for zero-impact vectors', () => {
    const unchanged = calculateCvss31BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N');
    expect(unchanged?.baseScore).toBe(0);
    expect(unchanged?.severity).toBe('NONE');

    const changed = calculateCvss31BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N');
    expect(changed?.baseScore).toBe(0);
    expect(changed?.severity).toBe('NONE');
  });

  it('returns undefined cleanly without throwing for CVSS v4.0, v3.0, and malformed vectors', () => {
    expect(
      calculateCvss31BaseScore(
        'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
      ),
    ).toBeUndefined();
    expect(
      calculateCvss31BaseScore('CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'),
    ).toBeUndefined();
    expect(calculateCvss31BaseScore('')).toBeUndefined();
    expect(calculateCvss31BaseScore('CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBeUndefined();
    expect(calculateCvss31BaseScore('not-a-vector')).toBeUndefined();
  });

  it('maps CVSS scores to severity thresholds accurately', () => {
    expect(scoreToSeverity(0)).toBe('NONE');
    expect(scoreToSeverity(0.1)).toBe('LOW');
    expect(scoreToSeverity(3.9)).toBe('LOW');
    expect(scoreToSeverity(4.0)).toBe('MEDIUM');
    expect(scoreToSeverity(6.9)).toBe('MEDIUM');
    expect(scoreToSeverity(7.0)).toBe('HIGH');
    expect(scoreToSeverity(8.9)).toBe('HIGH');
    expect(scoreToSeverity(9.0)).toBe('CRITICAL');
    expect(scoreToSeverity(10.0)).toBe('CRITICAL');
  });
});
