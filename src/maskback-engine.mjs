/**
 * MaskBack Core Redaction Engine (MIT License)
 * 100% local, zero-dependency, deterministic reversible PII redaction & restoration.
 * Zero outbound network calls. Session-scoped in-memory mapping only.
 */

export const TOKEN_REGEX = /\[(?:EMAIL|PHONE|AMOUNT|DATE|ID|IP|TERM)_\d+\]/g;
export const DEFAULT_CATEGORIES = ["EMAIL", "IP", "ID", "PHONE", "AMOUNT", "DATE", "TERM"];

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function digitCount(str) {
  const m = str.match(/\d/g);
  return m ? m.length : 0;
}

function isValidDateParts(a, b, c, isIso) {
  const month = isIso ? b : a;
  const day = isIso ? c : b;
  if (isIso) {
    return month >= 1 && month <= 12 && day >= 1 && day <= 31;
  }
  return a >= 1 && a <= 31 && b >= 1 && b <= 31 && (a <= 12 || b <= 12);
}

function collectRegexMatches(text, regex, type, priority, groupIndex, validator) {
  const results = [];
  regex.lastIndex = 0;
  let m;
  while ((m = regex.exec(text)) !== null) {
    const val = groupIndex ? m[groupIndex] : m[0];
    if (!val) continue;
    const start = groupIndex ? m.index + m[0].lastIndexOf(val) : m.index;
    const end = start + val.length;
    if (validator && !validator(val, m)) continue;
    results.push({ start, end, type, value: val, priority });
    if (m.index === regex.lastIndex) regex.lastIndex++;
  }
  return results;
}

export function createMaskBackEngine(options = {}) {
  const state = {
    customTerms: Array.isArray(options.customTerms) ? options.customTerms.slice() : [],
    valueToToken: new Map(),
    tokenToEntry: new Map(),
    counters: { EMAIL: 0, PHONE: 0, AMOUNT: 0, DATE: 0, ID: 0, IP: 0, TERM: 0 }
  };

  function detectMatchesInSegment(segment, offset, enabled) {
    const candidates = [];

    if (enabled.has("EMAIL")) {
      candidates.push(...collectRegexMatches(
        segment,
        /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
        "EMAIL", 90, 0
      ));
    }

    if (enabled.has("IP")) {
      candidates.push(...collectRegexMatches(
        segment,
        /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g,
        "IP", 85, 0
      ));
    }

    if (enabled.has("ID")) {
      candidates.push(...collectRegexMatches(segment, /\b\d{3}-\d{2}-\d{4}\b/g, "ID", 82, 0));
      candidates.push(...collectRegexMatches(segment, /\b\d{2}-\d{7}\b/g, "ID", 80, 0));
      candidates.push(...collectRegexMatches(segment, /\b[A-Z]{1,2}\d{6}\([0-9A]\)/g, "ID", 82, 0));
      candidates.push(...collectRegexMatches(segment, /\b(?:\d{4}[-\s]){3}\d{4}\b/g, "ID", 82, 0));
      candidates.push(...collectRegexMatches(
        segment,
        /\b(?:ID|SSN|EIN|TIN|ACCT|ACC|EMP|REF|CASE|INV|DOC|TAX|REG|PASSPORT|LIC)[-#][A-Z0-9]*\d{3,}[A-Z0-9-]*\b/g,
        "ID", 80, 0
      ));
      candidates.push(...collectRegexMatches(
        segment,
        /\b(?:ID|SSN|EIN|TIN|Account|Acct|Passport|Tax\s*ID|License)\s*(?:#|:|No\.?)\s*([A-Z0-9][A-Z0-9-]{3,})/gi,
        "ID", 81, 1
      ));
    }

    if (enabled.has("PHONE")) {
      candidates.push(...collectRegexMatches(
        segment,
        /\b(?:Tel|Phone|Ph|Mobile|Mob|Cell|Fax|WhatsApp|Call)\s*(?::|#)?\s*(\+?\d[\d\s().-]{6,17}\d)/gi,
        "PHONE", 78, 1,
        (val) => { const d = digitCount(val); return d >= 7 && d <= 15; }
      ));
      candidates.push(...collectRegexMatches(
        segment,
        /(?<!\w)\+\d{1,3}[\s.-]?(?:\(?\d{1,4}\)?[\s.-]?){1,4}\d{3,4}(?!\w)/g,
        "PHONE", 76, 0,
        (val) => { const d = digitCount(val); return d >= 8 && d <= 15; }
      ));
      candidates.push(...collectRegexMatches(
        segment,
        /(?<!\w)(?:1[\s.-]?)?(?:\(\d{3}\)\s*\d{3}[\s.-]\d{4}|\b\d{3}[\s.-]\d{3}[\s.-]\d{4}\b)/g,
        "PHONE", 75, 0,
        (val) => { const d = digitCount(val); return d >= 10 && d <= 11; }
      ));
      candidates.push(...collectRegexMatches(
        segment,
        /\b(?:\(0\d{2,4}\)|0\d{2,4})[\s.-]\d{3,4}[\s.-]?\d{3,4}\b/g,
        "PHONE", 75, 0,
        (val) => { const d = digitCount(val); return d >= 10 && d <= 11; }
      ));
      candidates.push(...collectRegexMatches(
        segment,
        /(?:\(852\)[\s.-]?\d{4}[\s.-]?\d{4}|\b[5689]\d{3}[\s-]\d{4}\b)/g,
        "PHONE", 74, 0,
        (val) => { const d = digitCount(val); return d >= 8 && d <= 11; }
      ));
    }

    if (enabled.has("AMOUNT")) {
      candidates.push(...collectRegexMatches(
        segment,
        /(?:HK\$|US\$|CA\$|AU\$|SG\$|NZ\$|NT\$|RMB|CNY|USD|EUR|GBP|JPY|HKD|CAD|AUD|SGD|CHF|[$€£¥₹₩])\s*\d+(?:,\d{3})*(?:\.\d{1,2})?(?:\s*(?:million|billion|thousand|[KMBkmb])\b)?(?:\s*(?:USD|EUR|GBP|JPY|HKD|CAD|AUD|SGD|RMB|CNY|CHF)\b)?/g,
        "AMOUNT", 70, 0
      ));
      candidates.push(...collectRegexMatches(
        segment,
        /\b\d+(?:,\d{3})*(?:\.\d{1,2})?(?:\s*(?:million|billion|thousand|[KMB]))?\s*(?:USD|EUR|GBP|JPY|HKD|CAD|AUD|SGD|RMB|CNY|CHF)\b/g,
        "AMOUNT", 70, 0
      ));
    }

    if (enabled.has("DATE")) {
      candidates.push(...collectRegexMatches(
        segment,
        /\b(\d{4})[-/](\d{1,2})[-/](\d{1,2})\b/g,
        "DATE", 65, 0,
        (_, m) => isValidDateParts(parseInt(m[1], 10), parseInt(m[2], 10), parseInt(m[3], 10), true)
      ));
      candidates.push(...collectRegexMatches(
        segment,
        /\b(\d{1,2})[-/](\d{1,2})[-/](\d{2,4})\b/g,
        "DATE", 64, 0,
        (_, m) => isValidDateParts(parseInt(m[1], 10), parseInt(m[2], 10), parseInt(m[3], 10), false)
      ));
      candidates.push(...collectRegexMatches(
        segment,
        /\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2}(?:st|nd|rd|th)?(?:,?\s+\d{4})?\b/gi,
        "DATE", 65, 0
      ));
      candidates.push(...collectRegexMatches(
        segment,
        /\b\d{1,2}(?:st|nd|rd|th)?\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)(?:,?\s+\d{4})?\b/gi,
        "DATE", 65, 0
      ));
    }

    if (enabled.has("TERM") && state.customTerms.length > 0) {
      const sortedTerms = state.customTerms.slice().sort((a, b) => b.length - a.length);
      for (const term of sortedTerms) {
        const escaped = escapeRegExp(term);
        const leftBoundary = /^\w/.test(term) ? "(?<!\\w)" : "";
        const rightBoundary = /\w$/.test(term) ? "(?!\\w)" : "";
        const rx = new RegExp(leftBoundary + escaped + rightBoundary, "gi");
        candidates.push(...collectRegexMatches(segment, rx, "TERM", 95, 0));
      }
    }

    candidates.sort((a, b) => {
      const lenDiff = (b.end - b.start) - (a.end - a.start);
      if (lenDiff !== 0) return lenDiff;
      if (b.priority !== a.priority) return b.priority - a.priority;
      return a.start - b.start;
    });

    const accepted = [];
    for (const c of candidates) {
      let overlaps = false;
      for (const a of accepted) {
        if (c.start < a.end && c.end > a.start) {
          overlaps = true;
          break;
        }
      }
      if (!overlaps) {
        accepted.push({
          start: c.start + offset,
          end: c.end + offset,
          type: c.type,
          value: c.value
        });
      }
    }
    return accepted;
  }

  function getOrAssignToken(type, exactValue) {
    if (state.valueToToken.has(exactValue)) {
      return state.valueToToken.get(exactValue);
    }
    state.counters[type] = (state.counters[type] || 0) + 1;
    const token = `[${type}_${state.counters[type]}]`;
    state.valueToToken.set(exactValue, token);
    state.tokenToEntry.set(token, { token, type, value: exactValue });
    return token;
  }

  return {
    setCustomTerms(terms = []) {
      state.customTerms = terms.map((t) => String(t).trim()).filter(Boolean);
    },

    mask(text, categories = DEFAULT_CATEGORIES) {
      if (!text) return { masked: "", count: 0 };
      const enabled = new Set(categories);
      const allAccepted = [];
      let cursor = 0;
      TOKEN_REGEX.lastIndex = 0;
      let tm;
      while ((tm = TOKEN_REGEX.exec(text)) !== null) {
        if (tm.index > cursor) {
          allAccepted.push(...detectMatchesInSegment(text.slice(cursor, tm.index), cursor, enabled));
        }
        cursor = tm.index + tm[0].length;
      }
      if (cursor < text.length) {
        allAccepted.push(...detectMatchesInSegment(text.slice(cursor), cursor, enabled));
      }

      allAccepted.sort((a, b) => a.start - b.start);

      let out = "";
      let pos = 0;
      for (const m of allAccepted) {
        out += text.slice(pos, m.start);
        out += getOrAssignToken(m.type, m.value);
        pos = m.end;
      }
      out += text.slice(pos);

      return { masked: out, count: allAccepted.length };
    },

    restore(text) {
      if (!text) return { restored: "", count: 0, unknownTokens: [] };
      let count = 0;
      const unknownSet = new Set();
      const restored = text.replace(TOKEN_REGEX, (token) => {
        if (state.tokenToEntry.has(token)) {
          count++;
          return state.tokenToEntry.get(token).value;
        }
        unknownSet.add(token);
        return token;
      });
      return { restored, count, unknownTokens: Array.from(unknownSet) };
    },

    getMappings() {
      return Array.from(state.tokenToEntry.values());
    },

    clearSession() {
      state.valueToToken.clear();
      state.tokenToEntry.clear();
      state.counters = { EMAIL: 0, PHONE: 0, AMOUNT: 0, DATE: 0, ID: 0, IP: 0, TERM: 0 };
    }
  };
}
