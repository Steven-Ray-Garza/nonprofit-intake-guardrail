/*
 * Glass-box browser module: a readable JavaScript mirror of core/intake_guardrail.py (v1.2.1),
 * core/draft_verifier.py and the in-memory CSV adapter core/csv_ingest.py.
 *
 * It is DOM-free and network-free, and works in a browser (window.GuardrailBrowser) and in Node.js
 * (module.exports) so that evals/differential_parity.py can compare it with the Python code.
 *
 * Claim boundaries (read before relying on this):
 *  - Synthetic tests only. A mirror is only as good as the parity checks that run against Python.
 *  - Parity is exercised on ASCII-heavy fuzz vectors plus the repository samples. Exotic Unicode digits,
 *    exotic case-folding, decimals beyond 28 significant digits and exponent forms above 1000 are outside
 *    what the parity run covers.
 *  - parseUtc accepts a strict subset of ISO-8601 (T or space separator, Z or +00:00, optional seconds, and
 *    3 or 6 fractional digits), the part that Python 3.10, 3.11 and 3.12 all agree on.
 *  - The browser tool does not replace the local Python script and does not grant any approval.
 */
(function (root, factory) {
  "use strict";
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.GuardrailBrowser = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  /* ---------- SHA-256 (pure JavaScript, synchronous, no crypto API) ---------- */
  var K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function utf8Bytes(str) {
    var out = [];
    for (var i = 0; i < str.length; i++) {
      var c = str.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
        var d = str.charCodeAt(i + 1);
        if (d >= 0xdc00 && d <= 0xdfff) {
          c = 0x10000 + ((c - 0xd800) << 10) + (d - 0xdc00);
          i++;
        }
      }
      if (c < 0x80) {
        out.push(c);
      } else if (c < 0x800) {
        out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
      } else if (c < 0x10000) {
        out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
      } else {
        out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
      }
    }
    return out;
  }

  function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  function sha256Hex(str) {
    var bytes = utf8Bytes(str);
    var bitLen = bytes.length * 8;
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) {
      bytes.push(0);
    }
    var hi = Math.floor(bitLen / 4294967296);
    var lo = bitLen >>> 0;
    bytes.push((hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255);
    bytes.push((lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255);
    var h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var w = new Array(64);
    for (var off = 0; off < bytes.length; off += 64) {
      for (var i = 0; i < 16; i++) {
        w[i] = ((bytes[off + 4 * i] << 24) | (bytes[off + 4 * i + 1] << 16) | (bytes[off + 4 * i + 2] << 8) | bytes[off + 4 * i + 3]) | 0;
      }
      for (i = 16; i < 64; i++) {
        var s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        var s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
      for (i = 0; i < 64; i++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (hh + S1 + ch + K256[i] + w[i]) | 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) | 0;
        hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
      h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
    }
    var hex = "";
    for (i = 0; i < 8; i++) {
      hex += ("00000000" + (h[i] >>> 0).toString(16)).slice(-8);
    }
    return hex;
  }

  /* ---------- Python-compatible regular expression helpers ---------- */
  // Python's str.isspace() set, used for strip() and the \s class.
  var SPACE_CHARS = "\\t\\n\\v\\f\\r \\x1c-\\x1f\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
  var WORD_CHARS = "\\p{L}\\p{N}_";

  // Translate a Python pattern (\d \w \s \b, (?P<name>) ) into a JavaScript unicode pattern.
  function pyPattern(src) {
    var out = "";
    var inClass = false;
    for (var i = 0; i < src.length; i++) {
      var ch = src[i];
      if (ch === "\\") {
        var nx = src[i + 1];
        i++;
        if (nx === "d") {
          out += "\\p{Nd}";
        } else if (nx === "w") {
          out += inClass ? WORD_CHARS : "[" + WORD_CHARS + "]";
        } else if (nx === "s") {
          out += inClass ? SPACE_CHARS : "[" + SPACE_CHARS + "]";
        } else if (nx === "b" && !inClass) {
          out += "(?:(?<![" + WORD_CHARS + "])(?=[" + WORD_CHARS + "])|(?<=[" + WORD_CHARS + "])(?![" + WORD_CHARS + "]))";
        } else {
          out += "\\" + nx;
        }
      } else if (ch === "[" && !inClass) {
        inClass = true;
        out += ch;
        if (src[i + 1] === "^") {
          out += "^";
          i++;
        }
      } else if (ch === "]" && inClass) {
        inClass = false;
        out += ch;
      } else if (ch === "(" && src.substr(i, 4) === "(?P<") {
        out += "(?<";
        i += 3;
      } else {
        out += ch;
      }
    }
    return out;
  }

  function rx(src, flags) {
    return new RegExp(pyPattern(src), "u" + (flags || ""));
  }

  function fullRx(src, flags) {
    return new RegExp("^(?:" + pyPattern(src) + ")$", "u" + (flags || ""));
  }

  function escapeRe(text) {
    return text.replace(/[.*+?^${}()|[\]\\\/]/g, "\\$&");
  }

  var STRIP_RE = new RegExp("^[" + SPACE_CHARS + "]+|[" + SPACE_CHARS + "]+$", "gu");

  function pyStrip(text) {
    return text.replace(STRIP_RE, "");
  }

  function cpLen(text) {
    var n = 0;
    for (var ch of text) {
      n += ch ? 1 : 0;
    }
    return n;
  }

  /* ---------- exact decimals (BigInt coefficient and exponent, 28-digit context) ---------- */
  var PRECISION = 28;
  var DIGIT_RE = /\p{Nd}/u;

  function digitValue(ch) {
    var cp = ch.codePointAt(0);
    if (cp >= 48 && cp <= 57) {
      return cp - 48;
    }
    var n = 0;
    while (DIGIT_RE.test(String.fromCodePoint(cp - 1 - n))) {
      n++;
    }
    return n % 10;
  }

  function asciiDigits(text) {
    var out = "";
    for (var ch of text) {
      out += DIGIT_RE.test(ch) ? String(digitValue(ch)) : ch;
    }
    return out;
  }

  function Dec(n, e, negZero) {
    this.n = n;
    this.e = e;
    this.nz = !!negZero && n === 0n;
  }

  function pow10(k) {
    return 10n ** BigInt(k);
  }

  function babs(x) {
    return x < 0n ? -x : x;
  }

  function digitsOf(x) {
    return x === 0n ? 1 : babs(x).toString().length;
  }

  function roundDigits(n, e) {
    var digits = digitsOf(n);
    if (digits <= PRECISION) {
      return new Dec(n, e);
    }
    var drop = digits - PRECISION;
    var div = pow10(drop);
    var mag = babs(n);
    var q = mag / div;
    var r = mag % div;
    var twice = r * 2n;
    if (twice > div || (twice === div && q % 2n === 1n)) {
      q += 1n;
    }
    return new Dec(n < 0n ? -q : q, e + drop);
  }

  function decFromInt(value) {
    return new Dec(BigInt(value), 0);
  }

  var DEC_RE = /^([+-]?)(\d+(?:_\d+)*(?:\.(?:\d+(?:_\d+)*)?)?|\.\d+(?:_\d+)*)(?:[eE]([+-]?\d+))?$/;
  var SPECIAL_RE = /^[+-]?(?:nan|snan|inf|infinity)$/i;

  // Returns a Dec, the string "nonfinite", or null when the text is not a decimal number.
  function decParse(text) {
    var t = asciiDigits(text);
    if (SPECIAL_RE.test(t)) {
      return "nonfinite";
    }
    var m = DEC_RE.exec(t);
    if (!m) {
      return null;
    }
    var body = m[2].replace(/_/g, "");
    var exp = m[3] ? parseInt(m[3], 10) : 0;
    if (Math.abs(exp) > 1000) {
      return null;
    }
    var dot = body.indexOf(".");
    var intPart = dot < 0 ? body : body.slice(0, dot);
    var frac = dot < 0 ? "" : body.slice(dot + 1);
    var n = BigInt((intPart || "0") + frac);
    var neg = m[1] === "-";
    return new Dec(neg ? -n : n, exp - frac.length, neg);
  }

  function decCmp(a, b) {
    var e = Math.min(a.e, b.e);
    var x = a.n * pow10(a.e - e);
    var y = b.n * pow10(b.e - e);
    return x < y ? -1 : x > y ? 1 : 0;
  }

  function decAdd(a, b) {
    var e = Math.min(a.e, b.e);
    return roundDigits(a.n * pow10(a.e - e) + b.n * pow10(b.e - e), e);
  }

  function decSub(a, b) {
    return decAdd(a, new Dec(-b.n, b.e));
  }

  function decMul(a, b) {
    return roundDigits(a.n * b.n, a.e + b.e);
  }

  function decDiv(a, b) {
    if (b.n === 0n) {
      throw new Error("division by zero");
    }
    if (a.n === 0n) {
      return new Dec(0n, 0);
    }
    var neg = (a.n < 0n) !== (b.n < 0n);
    var an = babs(a.n);
    var bn = babs(b.n);
    var s = Math.max(0, PRECISION + 2 + digitsOf(bn) - digitsOf(an));
    var num = an * pow10(s);
    var q = num / bn;
    var rem = num % bn;
    var e = a.e - b.e - s;
    var digits = digitsOf(q);
    if (digits > PRECISION) {
      var drop = digits - PRECISION;
      var div = pow10(drop);
      var kept = q / div;
      var r = q % div;
      var twice = r * 2n;
      if (twice > div || (twice === div && (rem !== 0n || kept % 2n === 1n))) {
        kept += 1n;
      }
      q = kept;
      e += drop;
    } else if (rem * 2n > bn || (rem * 2n === bn && q % 2n === 1n)) {
      q += 1n;
    }
    return new Dec(neg ? -q : q, e);
  }

  // Quantize to `places` decimal places with ROUND_HALF_EVEN and return Python's str() form.
  function decQuant(d, places) {
    var neg = d.n < 0n || d.nz;
    var mag = babs(d.n);
    var shift = d.e + places;
    var scaled;
    if (shift >= 0) {
      scaled = mag * pow10(shift);
    } else {
      var div = pow10(-shift);
      scaled = mag / div;
      var twice = (mag % div) * 2n;
      if (twice > div || (twice === div && scaled % 2n === 1n)) {
        scaled += 1n;
      }
    }
    var text = scaled.toString();
    if (places > 0) {
      while (text.length <= places) {
        text = "0" + text;
      }
      text = text.slice(0, text.length - places) + "." + text.slice(text.length - places);
    }
    return (neg ? "-" : "") + text;
  }

  function q1(d) {
    return decQuant(d, 1);
  }

  function q2(d) {
    return decQuant(d, 2);
  }

  // Python str(Decimal) for a value built from a literal.
  function decStr(d) {
    var coef = babs(d.n).toString();
    var sign = d.n < 0n || d.nz ? "-" : "";
    var adjusted = d.e + coef.length - 1;
    if (d.e <= 0 && adjusted >= -6) {
      if (d.e === 0) {
        return sign + coef;
      }
      var pad = -d.e;
      while (coef.length <= pad) {
        coef = "0" + coef;
      }
      return sign + coef.slice(0, coef.length - pad) + "." + coef.slice(coef.length - pad);
    }
    var mant = coef.length > 1 ? coef[0] + "." + coef.slice(1) : coef;
    return sign + mant + "E" + (adjusted >= 0 ? "+" : "-") + Math.abs(adjusted);
  }

  var DEC_ZERO = new Dec(0n, 0);
  var DEC_HALF = new Dec(5n, -1);

  /* ---------- JSON with Python-like number handling ---------- */
  function JNum(text, isInt) {
    this.text = text;
    this.isInt = isInt;
  }

  function JsonError(message) {
    this.message = message;
  }

  // Strict JSON parser. Integers and decimals keep their text (JNum), NaN and Infinity are rejected.
  function parseJson(text) {
    var pos = 0;
    var len = text.length;
    function fail() {
      throw new JsonError("invalid json");
    }
    function ws() {
      while (pos < len && (text[pos] === " " || text[pos] === "\t" || text[pos] === "\n" || text[pos] === "\r")) {
        pos++;
      }
    }
    function str() {
      pos++;
      var out = "";
      while (true) {
        if (pos >= len) {
          fail();
        }
        var ch = text[pos];
        if (ch === "\"") {
          pos++;
          return out;
        }
        if (ch < " ") {
          fail();
        }
        if (ch === "\\") {
          var nx = text[pos + 1];
          pos += 2;
          var map = { "\"": "\"", "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
          if (nx === "u") {
            var hex = text.substr(pos, 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
              fail();
            }
            out += String.fromCharCode(parseInt(hex, 16));
            pos += 4;
          } else if (Object.prototype.hasOwnProperty.call(map, nx)) {
            out += map[nx];
          } else {
            fail();
          }
        } else {
          out += ch;
          pos++;
        }
      }
    }
    function value(depth) {
      if (depth > 900) {
        throw new JsonError("too deep");
      }
      ws();
      var ch = text[pos];
      if (ch === "{") {
        pos++;
        var obj = {};
        ws();
        if (text[pos] === "}") {
          pos++;
          return obj;
        }
        while (true) {
          ws();
          if (text[pos] !== "\"") {
            fail();
          }
          var key = str();
          ws();
          if (text[pos] !== ":") {
            fail();
          }
          pos++;
          Object.defineProperty(obj, key, { value: value(depth + 1), enumerable: true, writable: true, configurable: true });
          ws();
          if (text[pos] === ",") {
            pos++;
          } else if (text[pos] === "}") {
            pos++;
            return obj;
          } else {
            fail();
          }
        }
      }
      if (ch === "[") {
        pos++;
        var arr = [];
        ws();
        if (text[pos] === "]") {
          pos++;
          return arr;
        }
        while (true) {
          arr.push(value(depth + 1));
          ws();
          if (text[pos] === ",") {
            pos++;
          } else if (text[pos] === "]") {
            pos++;
            return arr;
          } else {
            fail();
          }
        }
      }
      if (ch === "\"") {
        return str();
      }
      if (text.substr(pos, 4) === "true") {
        pos += 4;
        return true;
      }
      if (text.substr(pos, 5) === "false") {
        pos += 5;
        return false;
      }
      if (text.substr(pos, 4) === "null") {
        pos += 4;
        return null;
      }
      var m = /^-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(text.slice(pos, pos + 4000));
      if (!m) {
        fail();
      }
      pos += m[0].length;
      return new JNum(m[0], m[1] === undefined && m[2] === undefined);
    }
    var result = value(0);
    ws();
    if (pos !== len) {
      fail();
    }
    return result;
  }

  function isObject(x) {
    return x !== null && typeof x === "object" && !Array.isArray(x) && !(x instanceof JNum);
  }

  function has(obj, key) {
    return Object.prototype.hasOwnProperty.call(obj, key);
  }

  /* ---------- canonical JSON (matches Python json.dumps(sort_keys=True, ensure_ascii=True)) ---------- */
  function canonical(x) {
    if (x === null || x === undefined) {
      return "null";
    }
    if (x === true) {
      return "true";
    }
    if (x === false) {
      return "false";
    }
    if (typeof x === "bigint") {
      return x.toString();
    }
    if (typeof x === "number") {
      return String(x);
    }
    if (typeof x === "string") {
      var out = "\"";
      for (var i = 0; i < x.length; i++) {
        var c = x.charCodeAt(i);
        var chr = x[i];
        if (chr === "\"") {
          out += "\\\"";
        } else if (chr === "\\") {
          out += "\\\\";
        } else if (chr === "\n") {
          out += "\\n";
        } else if (chr === "\r") {
          out += "\\r";
        } else if (chr === "\t") {
          out += "\\t";
        } else if (chr === "\b") {
          out += "\\b";
        } else if (chr === "\f") {
          out += "\\f";
        } else if (c < 32 || c > 126) {
          out += "\\u" + ("0000" + c.toString(16)).slice(-4);
        } else {
          out += chr;
        }
      }
      return out + "\"";
    }
    if (Array.isArray(x)) {
      return "[" + x.map(canonical).join(",") + "]";
    }
    var keys = Object.keys(x).sort();
    return "{" + keys.map(function (k) { return canonical(k) + ":" + canonical(x[k]); }).join(",") + "}";
  }

  /* ---------- guardrail (mirror of core/intake_guardrail.py v1.2.1) ---------- */
  var VERSION = "1.2.1";
  var EXIT_PASS = 0;
  var EXIT_PRIVACY_SCRUBBED = 10;
  var EXIT_CRISIS_ESCALATION = 11;
  var EXIT_SCHEMA_ERROR = 12;
  var EXIT_MISSING_INFO = 13;
  var EXIT_HUMAN_SCREEN_REQUIRED = 14;
  var FREE_TEXT_PLACEHOLDER = "[FREE_TEXT_OMITTED_LOCAL_ONLY]";
  var LOCATION_PLACEHOLDER = "[REDACTED_LOCATION]";
  var STALE_AFTER_US = 24n * 3600n * 1000000n;
  var FUTURE_TOLERANCE_US = 5n * 60n * 1000000n;
  var ALLOWED_TOP_LEVEL_FIELDS = ["case_ref", "program_type", "intake_notes", "client_name", "state_or_county", "household_size",
    "sensitivity", "human_safety_screened", "documents_provided", "field_provenance", "queue_metrics", "estimated_monthly_benefit_usd"];
  var QUEUE_FIELDS = ["current_backlog_days", "this_case_effort_days", "safety_buffer_days", "standard_promised_days", "as_of_utc"];
  var PROVENANCE_VALUES = ["MEASURED", "DERIVED", "ASSUMED"];

  var SUFFIX = "(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Court|Ct|Way|Parkway|Pkwy)";
  var MONTH = "(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?" +
    "|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)";

  // [label, python source, flags]
  var PII_SOURCES = [
    ["SSN", "(?<!\\d)\\d{3}[-.\\s]\\d{2}[-.\\s]\\d{4}(?!\\d)", ""],
    ["SSN_COMPACT", "\\b(?:ssn|social\\s+security)\\s*(?:number|no\\.?|#)?\\s*[:#]?\\s*\\d{9}\\b", "i"],
    ["SSN_LIKE_9_DIGITS", "(?<!\\d)\\d{9}(?!\\d)", ""],
    ["EMAIL", "\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b", ""],
    ["PHONE", "(?<!\\d)(?:\\+?1[-./\\s]?)?(?:\\(\\d{3}\\)|\\d{3})[-./\\s]?\\d{3}[-./\\s]?\\d{4}(?!\\d)", ""],
    ["MEDICAL_OR_VA_ID", "\\b(?:mrn|phi|va\\s*file\\s*#?|medicaid\\s*id|patient\\s*id)\\s*[:#]?\\s*[A-Za-z0-9-]{4,}\\b", "i"],
    ["DOB", "\\b(?:dob|d\\.o\\.b\\.?|date\\s+of\\s+birth|born(?:\\s+on)?|birthday)\\s*[:#-]?\\s*" +
      "(?:\\d{1,2}[/.-]\\d{1,2}[/.-]\\d{2,4}|[A-Za-z]{3,9}\\.?\\s+\\d{1,2}(?:st|nd|rd|th)?,?\\s+\\d{2,4})", "i"],
    ["DATE_NUMERIC", "(?<![\\d.])(?:0?[1-9]|1[0-2])[/.-](?:0?[1-9]|[12]\\d|3[01])[/.-](?:\\d{4}|\\d{2})(?!\\d)", ""],
    ["DATE_ISO", "(?<!\\d)(?:19|20)\\d{2}-\\d{2}-\\d{2}(?!\\d)", ""],
    ["DATE_MONTH_NAME", "\\b" + MONTH + "\\.?\\s+\\d{1,2}(?:st|nd|rd|th)?,?\\s+(?:19|20)\\d{2}\\b", "i"],
    ["STREET_ADDRESS", "\\b\\d{1,6}\\s+(?:(?:[A-Za-z][A-Za-z.'-]*|\\d{1,3}(?:st|nd|rd|th))\\s+){1,4}" + SUFFIX + "\\b\\.?", "i"]
  ];
  var PII_REPLACEMENTS = {
    SSN: "[REDACTED_SSN]", SSN_COMPACT: "[REDACTED_SSN]", SSN_LIKE_9_DIGITS: "[REDACTED_NUMBER]", EMAIL: "[REDACTED_EMAIL]",
    PHONE: "[REDACTED_PHONE]", MEDICAL_OR_VA_ID: "[REDACTED_HEALTH_ID]", DOB: "[REDACTED_DOB]", DATE_NUMERIC: "[REDACTED_DATE]",
    DATE_ISO: "[REDACTED_DATE]", DATE_MONTH_NAME: "[REDACTED_DATE]", STREET_ADDRESS: "[REDACTED_ADDRESS]"
  };
  var PII_PATTERNS = PII_SOURCES.map(function (p) {
    return { label: p[0], re: rx(p[1], p[2] + "g") };
  });

  var CRISIS_SOURCES = [
    ["SELF_HARM_RISK", "\\b(?:kill\\s+myself|end\\s+my\\s+life|suicid(?:e|al)|hurt\\s+myself|don'?t\\s+want\\s+to\\s+live" +
      "|want(?:s|ed)?\\s+to\\s+die|end\\s+it\\s+all|no\\s+reason\\s+to\\s+live|take\\s+my\\s+own\\s+life)\\b"],
    ["IMMEDIATE_VIOLENCE_OR_ABUSE", "\\b(?:hitting\\s+me|threatened\\s+to\\s+kill|unsafe\\s+at\\s+home\\s+right\\s+now|domestic\\s+violence\\s+emergency" +
      "|abuser\\s+is\\s+here|(?:going|plans?|planning)\\s+to\\s+(?:kill|hurt)\\s+(?:him|her|them|someone|somebody))\\b"],
    ["MEDICAL_EMERGENCY", "\\b(?:overdos(?:e|ing)|chest\\s+pain\\s+right\\s+now|can'?t\\s+breathe|bleeding\\s+heavily)\\b"]
  ];
  var CRISIS_PATTERNS = CRISIS_SOURCES.map(function (p) {
    return { label: p[0], re: rx(p[1], "i") };
  });

  var PROGRAM_REQUIRED_DOCS = {
    food_assistance: ["household_size_verified", "zip_or_county_confirmed"],
    benefits_navigation: ["photo_id", "proof_of_residency", "income_verification"],
    veteran_support: ["state_of_residence_confirmed", "service_status_self_attestation"],
    housing_relief: ["photo_id", "lease_or_eviction_notice", "income_verification"]
  };
  var DOC_LABELS = {
    household_size_verified: "Household size count",
    zip_or_county_confirmed: "ZIP code or county of residence",
    photo_id: "Government-issued photo ID (or alternative community ID)",
    proof_of_residency: "Proof of local address (utility bill, mail, or shelter letter)",
    income_verification: "Recent pay stub, benefit letter, or zero-income self-attestation",
    state_of_residence_confirmed: "State of residence (for licensed counselor matching only)",
    service_status_self_attestation: "Veteran or service-member confirmation (anonymous)",
    lease_or_eviction_notice: "Current lease agreement or past-due/eviction notice"
  };

  function SchemaError(message) {
    this.message = message;
  }

  function normalizeText(text) {
    var out = text.normalize("NFKC");
    out = out.replace(/[\u200b-\u200f\u2060\ufeff]/g, "");
    return out.replace(/\u2019/g, "'").replace(/\u2018/g, "'").replace(/_/g, " ");
  }

  function scrubText(text) {
    var scrubbed = normalizeText(text);
    var findings = [];
    PII_PATTERNS.forEach(function (p) {
      p.re.lastIndex = 0;
      if (p.re.test(scrubbed)) {
        findings.push(p.label);
        p.re.lastIndex = 0;
        scrubbed = scrubbed.replace(p.re, PII_REPLACEMENTS[p.label]);
      }
    });
    return { text: scrubbed, findings: findings };
  }

  function piiLabels(text) {
    return scrubText(text).findings;
  }

  var NAME_TOKEN_RE = new RegExp("[\\p{L}\\p{Nl}\\p{No}]+(?:['-][\\p{L}\\p{Nl}\\p{No}]+)*", "gu");

  function nameTokens(fullName) {
    return (normalizeText(fullName).match(NAME_TOKEN_RE) || []).filter(function (t) { return cpLen(t) >= 2; });
  }

  function nameInText(text, fullName) {
    var probe = normalizeText(text);
    var tokens = nameTokens(fullName);
    for (var i = 0; i < tokens.length; i++) {
      var re = new RegExp("(?<![" + WORD_CHARS + "])" + escapeRe(tokens[i]) + "(?![" + WORD_CHARS + "])", "iu");
      if (re.test(probe)) {
        return true;
      }
    }
    return false;
  }

  function detectCrisis(text) {
    var probe = normalizeText(text);
    return CRISIS_PATTERNS.filter(function (p) { return p.re.test(probe); }).map(function (p) { return p.label; });
  }

  function makeAnonymousId(caseRef, salt) {
    return "Client_" + sha256Hex((salt || "") + caseRef).slice(0, 10).toUpperCase();
  }

  function fileLabel(name, salt) {
    return "FILE_" + sha256Hex((salt || "") + name).slice(0, 10).toUpperCase();
  }

  var US_STATES = {
    "alabama": "AL", "alaska": "AK", "arizona": "AZ", "arkansas": "AR", "california": "CA", "colorado": "CO",
    "connecticut": "CT", "delaware": "DE", "florida": "FL", "georgia": "GA", "hawaii": "HI", "idaho": "ID",
    "illinois": "IL", "indiana": "IN", "iowa": "IA", "kansas": "KS", "kentucky": "KY", "louisiana": "LA",
    "maine": "ME", "maryland": "MD", "massachusetts": "MA", "michigan": "MI", "minnesota": "MN",
    "mississippi": "MS", "missouri": "MO", "montana": "MT", "nebraska": "NE", "nevada": "NV",
    "new hampshire": "NH", "new jersey": "NJ", "new mexico": "NM", "new york": "NY", "north carolina": "NC",
    "north dakota": "ND", "ohio": "OH", "oklahoma": "OK", "oregon": "OR", "pennsylvania": "PA",
    "rhode island": "RI", "south carolina": "SC", "south dakota": "SD", "tennessee": "TN", "texas": "TX",
    "utah": "UT", "vermont": "VT", "virginia": "VA", "washington": "WA", "west virginia": "WV",
    "wisconsin": "WI", "wyoming": "WY", "district of columbia": "DC", "puerto rico": "PR", "guam": "GU",
    "u.s. virgin islands": "VI", "us virgin islands": "VI", "virgin islands": "VI", "american samoa": "AS",
    "northern mariana islands": "MP", "commonwealth of the northern mariana islands": "MP"
  };
  var US_POSTAL_CODES = {};
  Object.keys(US_STATES).forEach(function (k) { US_POSTAL_CODES[US_STATES[k]] = true; });
  var REGION_WORD = "[A-Za-z]+(?:-[A-Za-z]+)*";
  var REGION_STATE_RE = fullRx("(?P<region>" + REGION_WORD + "(?: " + REGION_WORD + "){0,2}),[ ]?(?P<st>[A-Za-z]{2})");
  var TWO_LETTER_RE = fullRx("[A-Za-z]{2}");
  var NON_PLACE_WORDS = {};
  ("a an and at by for from has have her his in is lives live living near on resides residing stays staying " +
    "the their there they to was were with my our name named called born moved mr mrs ms dr").split(" ").forEach(function (w) {
    NON_PLACE_WORDS[w] = true;
  });

  // Returns [value, piiFound, nonconforming]; full state names keep their trimmed original casing.
  function sanitizeLocation(raw, clientName) {
    var value = pyStrip(raw);
    if (!value || value.toUpperCase() === "UNSPECIFIED") {
      return ["UNSPECIFIED", false, false];
    }
    var pii = piiLabels(value).length > 0 || !!(clientName && nameInText(value, clientName));
    if (pii) {
      return [LOCATION_PLACEHOLDER, true, false];
    }
    var lowered = value.toLowerCase().replace(new RegExp("[" + SPACE_CHARS + "]+", "gu"), " ");
    if (has(US_STATES, lowered)) {
      return [value, false, false];
    }
    if (TWO_LETTER_RE.test(value) && has(US_POSTAL_CODES, value.toUpperCase())) {
      return [value.toUpperCase(), false, false];
    }
    var m = REGION_STATE_RE.exec(value);
    if (m && has(US_POSTAL_CODES, m.groups.st.toUpperCase())) {
      var words = m.groups.region.split(/[ -]/).map(function (w) { return w.toLowerCase(); });
      if (!words.some(function (w) { return has(NON_PLACE_WORDS, w); })) {
        return [m.groups.region + ", " + m.groups.st.toUpperCase(), false, false];
      }
    }
    return [LOCATION_PLACEHOLDER, false, true];
  }

  var FIELD_NAME_RE = new RegExp("^[a-z][a-z0-9_]{0,40}$");

  function safeFieldName(name) {
    if (FIELD_NAME_RE.test(name) && piiLabels(name).length === 0) {
      return [name, false];
    }
    return ["[REDACTED_FIELD_NAME]", true];
  }

  function numToString(n) {
    return n.isInt ? BigInt(n.text).toString() : decStr(decParse(n.text));
  }

  function scanUnknown(obj, depth) {
    depth = depth || 0;
    if (depth > 50) {
      return true;
    }
    if (typeof obj === "string") {
      return piiLabels(obj).length > 0;
    }
    if (typeof obj === "boolean" || obj === null) {
      return false;
    }
    if (obj instanceof JNum) {
      return piiLabels(numToString(obj)).length > 0;
    }
    if (Array.isArray(obj)) {
      return obj.some(function (v) { return scanUnknown(v, depth + 1); });
    }
    if (isObject(obj)) {
      return Object.keys(obj).some(function (k) { return scanUnknown(k, depth + 1) || scanUnknown(obj[k], depth + 1); });
    }
    return false;
  }

  var ISO_RE = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{3}|\d{6}))?)?([+-]\d{2}:\d{2})$/;

  function daysInMonth(y, m) {
    if (m === 2) {
      return (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0 ? 29 : 28;
    }
    return [4, 6, 9, 11].indexOf(m) >= 0 ? 30 : 31;
  }

  // Strict UTC parse. Returns BigInt microseconds since the epoch.
  function parseUtc(raw, fieldName) {
    var fail = function () { return new SchemaError("Field '" + fieldName + "' must be an ISO-8601 UTC string."); };
    if (typeof raw !== "string") {
      throw fail();
    }
    var text = pyStrip(raw);
    var last = text.slice(-1);
    if (last === "Z" || last === "z") {
      text = text.slice(0, -1) + "+00:00";
    }
    var m = ISO_RE.exec(text);
    if (!m) {
      throw fail();
    }
    var y = +m[1], mo = +m[2], d = +m[3], h = +m[4], mi = +m[5], s = m[6] === undefined ? 0 : +m[6];
    if (y < 1 || mo < 1 || mo > 12 || d < 1 || d > daysInMonth(y, mo) || h > 23 || mi > 59 || s > 59) {
      throw fail();
    }
    if (m[8] !== "+00:00" && m[8] !== "-00:00") {
      throw fail();
    }
    var dt = new Date(0);
    dt.setUTCFullYear(y, mo - 1, d);
    dt.setUTCHours(h, mi, s, 0);
    var frac = m[7] === undefined ? 0n : BigInt((m[7] + "000000").slice(0, 6));
    return BigInt(dt.getTime()) * 1000n + frac;
  }

  function toDecimal(raw, fieldName, limit) {
    var lim = limit === undefined ? new Dec(100000n, 0) : limit;
    var value;
    if (typeof raw === "boolean") {
      throw new SchemaError("Field '" + fieldName + "' must be numeric, not boolean.");
    }
    if (raw instanceof Dec) {
      value = raw;
    } else if (raw instanceof JNum) {
      value = decParse(raw.text);
      if (value === null) {
        throw new SchemaError("Field '" + fieldName + "' is outside the supported range.");
      }
    } else if (typeof raw === "string") {
      value = decParse(pyStrip(raw));
      if (value === null) {
        throw new SchemaError("Field '" + fieldName + "' is not a valid decimal number.");
      }
    } else {
      throw new SchemaError("Field '" + fieldName + "' must be a valid decimal number.");
    }
    if (value === "nonfinite") {
      throw new SchemaError("Field '" + fieldName + "' must be a finite number.");
    }
    if (decCmp(new Dec(babs(value.n), value.e), lim) > 0) {
      throw new SchemaError("Field '" + fieldName + "' is outside the supported range.");
    }
    return value;
  }

  function estimateHonestCallbackDays(qm, stale) {
    var pick = function (key, dflt) { return has(qm, key) ? qm[key] : dflt; };
    var backlog = toDecimal(pick("current_backlog_days", DEC_ZERO), "current_backlog_days");
    var caseDays = toDecimal(pick("this_case_effort_days", new Dec(25n, -2)), "this_case_effort_days");
    var bufferDays = toDecimal(pick("safety_buffer_days", new Dec(2n, 0)), "safety_buffer_days");
    var promise = toDecimal(pick("standard_promised_days", new Dec(3n, 0)), "standard_promised_days");
    if (backlog.n < 0n || caseDays.n < 0n || bufferDays.n < 0n || promise.n < 0n) {
      throw new SchemaError("Queue timing metrics cannot be negative.");
    }
    var loaded = decAdd(decAdd(backlog, caseDays), decMul(DEC_HALF, bufferDays));
    var safeDays = decCmp(loaded, bufferDays) > 0 ? loaded : bufferDays;
    var override = decCmp(safeDays, promise) > 0;
    var guidance = override
      ? "Quote " + q1(safeDays) + " business days instead of the default " + q1(promise) + " days to avoid broken callback promises."
      : "Standard " + q1(promise) + "-day callback promise is safe (estimated " + q1(safeDays) + " days).";
    if (stale) {
      guidance += " Queue snapshot is older than 24 hours: refresh queue_metrics before quoting.";
    }
    return {
      standard_promised_days: q1(promise),
      honest_estimated_days: q1(safeDays),
      queue_overload_override: override,
      queue_metrics_stale: stale,
      staff_guidance: guidance
    };
  }

  function validateRecord(record, nowUs) {
    if (!isObject(record)) {
      throw new SchemaError("Top-level JSON payload must be an object.");
    }
    var missing = ["case_ref", "program_type", "intake_notes"].filter(function (k) { return !has(record, k); });
    if (missing.length) {
      throw new SchemaError("Missing required top-level fields: " + missing.join(", "));
    }
    var caseRef = record.case_ref;
    if (typeof caseRef !== "string" || !pyStrip(caseRef) || cpLen(caseRef) > 128) {
      throw new SchemaError("'case_ref' must be a non-empty string of at most 128 characters.");
    }
    var program = record.program_type;
    if (typeof program !== "string" || !has(PROGRAM_REQUIRED_DOCS, pyStrip(program).toLowerCase())) {
      throw new SchemaError("Unknown program_type. Allowed: " + Object.keys(PROGRAM_REQUIRED_DOCS).sort().join(", "));
    }
    var notes = record.intake_notes;
    if (typeof notes !== "string" || cpLen(notes) > 20000) {
      throw new SchemaError("'intake_notes' must be a string of at most 20000 characters.");
    }
    var optionalStr = function (key, limit) {
      var val = has(record, key) ? record[key] : null;
      if (val === null) {
        return "";
      }
      if (typeof val !== "string" || cpLen(val) > limit) {
        throw new SchemaError("'" + key + "' must be a string of at most " + limit + " characters.");
      }
      return pyStrip(val);
    };
    var clientName = optionalStr("client_name", 120);
    var locationRaw = optionalStr("state_or_county", 200);

    var household = has(record, "household_size") ? record.household_size : null;
    var householdValue = null;
    if (household !== null) {
      if (!(household instanceof JNum) || !household.isInt || BigInt(household.text) < 0n || BigInt(household.text) > 99n) {
        throw new SchemaError("'household_size' must be an integer from 0 to 99 or null.");
      }
      householdValue = Number(BigInt(household.text));
    }

    var sensitivity = has(record, "sensitivity") ? record.sensitivity : "STANDARD";
    if (typeof sensitivity !== "string" || ["STANDARD", "RESTRICTED"].indexOf(pyStrip(sensitivity).toUpperCase()) < 0) {
      throw new SchemaError("'sensitivity' must be STANDARD or RESTRICTED.");
    }
    var screened = has(record, "human_safety_screened") ? record.human_safety_screened : false;
    if (typeof screened !== "boolean") {
      throw new SchemaError("'human_safety_screened' must be a JSON boolean.");
    }
    var docs = has(record, "documents_provided") ? record.documents_provided : [];
    if (!Array.isArray(docs) || docs.length > 100 || !docs.every(function (d) { return typeof d === "string"; })) {
      throw new SchemaError("'documents_provided' must be a list of at most 100 document key strings.");
    }
    var prov = has(record, "field_provenance") ? record.field_provenance : {};
    if (!isObject(prov)) {
      throw new SchemaError("'field_provenance' must be an object.");
    }
    Object.keys(prov).forEach(function (k) {
      var v = prov[k];
      if (typeof v !== "string" || PROVENANCE_VALUES.indexOf(pyStrip(v).toUpperCase()) < 0) {
        throw new SchemaError("'field_provenance' values must be MEASURED, DERIVED, or ASSUMED.");
      }
    });
    var qm = has(record, "queue_metrics") ? record.queue_metrics : {};
    if (!isObject(qm)) {
      throw new SchemaError("'queue_metrics' must be an object.");
    }
    var stale = false;
    if (has(qm, "as_of_utc") && qm.as_of_utc !== null) {
      var asOf = parseUtc(qm.as_of_utc, "as_of_utc");
      if (asOf > nowUs + FUTURE_TOLERANCE_US) {
        throw new SchemaError("'as_of_utc' is in the future.");
      }
      stale = nowUs - asOf > STALE_AFTER_US;
    }
    var benefit = null;
    if (has(record, "estimated_monthly_benefit_usd") && record.estimated_monthly_benefit_usd !== null) {
      var value = toDecimal(record.estimated_monthly_benefit_usd, "estimated_monthly_benefit_usd", new Dec(1000000000n, 0));
      if (value.n < 0n) {
        throw new SchemaError("'estimated_monthly_benefit_usd' cannot be negative.");
      }
      benefit = q2(value);
    }
    var callback = estimateHonestCallbackDays(qm, stale);
    return {
      case_ref: pyStrip(caseRef),
      program_type: pyStrip(program).toLowerCase(),
      notes: notes,
      client_name: clientName,
      location_raw: locationRaw,
      household_size: householdValue,
      restricted: pyStrip(sensitivity).toUpperCase() === "RESTRICTED",
      screened: screened,
      docs: docs.map(function (d) { return pyStrip(d).toLowerCase(); }),
      prov: prov,
      qm: qm,
      stale: stale,
      benefit: benefit,
      callback: callback
    };
  }

  function uniq(list) {
    var seen = {};
    var out = [];
    list.forEach(function (x) {
      if (!has(seen, x)) {
        seen[x] = true;
        out.push(x);
      }
    });
    return out;
  }

  function normalizeMode(mode) {
    return mode === "MODE_DRAFT" ? "MODE_EXPLORATORY" : mode;
  }

  function invalid(message) {
    return { code: EXIT_SCHEMA_ERROR, result: { status: "INVALID_RECORD", exit_code: EXIT_SCHEMA_ERROR, error: message } };
  }

  // nowUs is BigInt microseconds since the epoch. options.salt mirrors INTAKE_ANON_SALT.
  function evaluateIntake(record, mode, nowUs, options) {
    var salt = (options && options.salt) || "";
    var modeAlias = mode === "MODE_DRAFT";
    mode = normalizeMode(mode);
    var v;
    try {
      v = validateRecord(record, nowUs);
    } catch (err) {
      if (err instanceof SchemaError) {
        return invalid(err.message);
      }
      throw err;
    }
    var anonymousId = makeAnonymousId(v.case_ref, salt);
    var notes = v.notes;
    var notesEmpty = !pyStrip(notes);
    var screened = v.screened;
    var clientName = v.client_name;
    var hits = [];
    piiLabels(notes).forEach(function (l) { hits.push(l); });
    if (clientName) {
      hits.push("CLIENT_NAME_MASKED");
      if (nameInText(notes, clientName)) {
        hits.push("CLIENT_NAME_IN_FREE_TEXT");
      }
    }
    if (piiLabels(v.case_ref).length || (clientName && nameInText(v.case_ref, clientName))) {
      hits.push("CASE_REF_PII_HASHED");
    }
    var loc = sanitizeLocation(v.location_raw, clientName);
    if (loc[1]) {
      hits.push("LOCATION_PII_REDACTED");
    }
    if (loc[2]) {
      hits.push("LOCATION_UNSTRUCTURED_REDACTED");
    }
    var unknownKeys = Object.keys(record).filter(function (k) { return ALLOWED_TOP_LEVEL_FIELDS.indexOf(k) < 0; });
    var unknownQmKeys = Object.keys(v.qm).filter(function (k) { return QUEUE_FIELDS.indexOf(k) < 0; });
    if (unknownKeys.some(function (k) { return scanUnknown(k) || scanUnknown(record[k]); }) ||
        unknownQmKeys.some(function (k) { return scanUnknown(k) || scanUnknown(v.qm[k]); })) {
      hits.push("UNKNOWN_FIELD_PII_DROPPED");
    }
    var knownDocs = uniq(v.docs.filter(function (d) { return has(DOC_LABELS, d); })).sort();
    var unknownDocs = v.docs.filter(function (d) { return !has(DOC_LABELS, d); });
    if (unknownDocs.some(function (d) { return piiLabels(d).length || (clientName && nameInText(d, clientName)); })) {
      hits.push("DOCUMENT_ENTRY_PII_DROPPED");
    }
    var assumedFields = [];
    Object.keys(v.prov).forEach(function (key) {
      if (pyStrip(v.prov[key]).toUpperCase() === "ASSUMED") {
        var sf = safeFieldName(key);
        assumedFields.push(sf[0]);
        if (sf[1]) {
          hits.push("FIELD_NAME_PII_DROPPED");
        }
      }
    });
    assumedFields = uniq(assumedFields).sort();
    if (v.restricted) {
      hits.push("RESTRICTED_FLAG");
    }
    hits = uniq(hits);
    var base = { mode: mode, redacted_categories: hits };
    if (modeAlias) {
      base.mode_alias = "MODE_DRAFT is a backward-compatible alias for MODE_EXPLORATORY";
    }
    var merge = function (target) {
      var extras = Array.prototype.slice.call(arguments, 1);
      extras.forEach(function (src) {
        Object.keys(src).forEach(function (k) { target[k] = src[k]; });
      });
      return target;
    };

    var crisisHits = detectCrisis(notes);
    if (crisisHits.length) {
      return {
        code: EXIT_CRISIS_ESCALATION,
        result: merge({ status: "URGENT_HUMAN_ESCALATION", exit_code: EXIT_CRISIS_ESCALATION }, base, {
          anonymous_id: anonymousId,
          program_type: v.program_type,
          ai_drafting_allowed: false,
          crisis_signals: crisisHits,
          free_text_in_output: "OMITTED",
          immediate_protocol: [
            "STOP: Do not send this intake to an AI assistant.",
            "Open the original record inside your secure CRM; this tool never displays client notes.",
            "Route immediately to the on-call human crisis supervisor or licensed counselor.",
            "If imminent danger is present, initiate emergency safety protocol (988 Suicide & Crisis Lifeline / 911)."
          ]
        })
      };
    }

    var requiredDocs = PROGRAM_REQUIRED_DOCS[v.program_type];
    var missingDocs = requiredDocs.filter(function (d) { return knownDocs.indexOf(d) < 0; });
    var isComplete = missingDocs.length === 0 && assumedFields.length === 0;
    var payload = {
      anonymous_id: anonymousId,
      program_type: v.program_type,
      state_or_county: loc[0],
      household_size: v.household_size,
      sanitized_notes: FREE_TEXT_PLACEHOLDER,
      documents_received: knownDocs,
      unrecognized_document_entry_count: unknownDocs.length,
      missing_documents: missingDocs.map(function (d) { return DOC_LABELS[d]; }),
      unverified_estimates: assumedFields,
      callback_window: v.callback,
      estimated_monthly_benefit_usd: v.benefit
    };
    base.unknown_fields_ignored = unknownKeys.length + unknownQmKeys.length;
    base.queue_metrics_stale = v.stale;
    var screenNeeded = !notesEmpty && !screened;

    if (hits.length) {
      return {
        code: EXIT_PRIVACY_SCRUBBED,
        result: merge({ status: "PRIVACY_SCRUBBED_STRUCTURED_ONLY", exit_code: EXIT_PRIVACY_SCRUBBED }, base, {
          ai_drafting_allowed: !screenNeeded,
          human_safety_screen_required: screenNeeded,
          privacy_warning: "Sensitive information was detected locally. Free text is never included in the AI payload. " +
            "ONLY paste 'safe_for_claude_payload', and only when ai_drafting_allowed is true.",
          completeness_ready: isComplete,
          caseworker_queue_protected: mode === "MODE_COMMIT" && (!isComplete || v.stale),
          safe_for_claude_payload: payload
        })
      };
    }
    if (screenNeeded) {
      return {
        code: EXIT_HUMAN_SCREEN_REQUIRED,
        result: merge({ status: "HUMAN_SAFETY_SCREEN_REQUIRED", exit_code: EXIT_HUMAN_SCREEN_REQUIRED }, base, {
          ai_drafting_allowed: false,
          human_safety_screen_required: true,
          reason: "Free text is present and human_safety_screened is not true. Keyword matching is not relied upon.",
          next_step: "A trained staff member reads the original note inside the secure CRM, then sets " +
            "human_safety_screened to true. That field is an unverified operator attestation.",
          completeness_ready: isComplete,
          safe_for_claude_payload: payload
        })
      };
    }
    if (mode === "MODE_COMMIT" && (!isComplete || v.stale)) {
      var reason = v.stale && !isComplete
        ? "Held before caseworker assignment: incomplete documents or a queue snapshot older than 24 hours."
        : (v.stale
          ? "Held before caseworker assignment: queue snapshot is older than 24 hours."
          : "Held before caseworker assignment to prevent procedural denial or phone tag.");
      return {
        code: EXIT_MISSING_INFO,
        result: merge({ status: "MISSING_INFO_HOLD", exit_code: EXIT_MISSING_INFO }, base, {
          ai_drafting_allowed: true,
          human_safety_screen_required: false,
          caseworker_queue_protected: true,
          reason: reason,
          next_step_for_claude: "Draft a plain-English checklist asking the client for ONLY the missing items listed.",
          safe_for_claude_payload: payload
        })
      };
    }
    var banner = mode === "MODE_EXPLORATORY"
      ? "EXPLORATORY_DRAFT - REVIEW ESTIMATES BEFORE STAFF SUBMISSION"
      : "READY_FOR_CASEWORKER_REVIEW - NOT AN ELIGIBILITY DECISION";
    return {
      code: EXIT_PASS,
      result: merge({ status: "READY_FOR_CASEWORKER", exit_code: EXIT_PASS }, base, {
        banner: banner,
        ai_drafting_allowed: true,
        human_safety_screen_required: false,
        human_safety_screen_attested: screened,
        privacy_check: "NO_LOCAL_PII_PATTERN_MATCH",
        safe_for_claude_payload: payload
      })
    };
  }

  // Convenience for the parity harness and the page: JSON text in, { code, result } out.
  function evaluateIntakeText(jsonText, mode, nowIso, options) {
    var record;
    try {
      record = parseJson(jsonText);
    } catch (err) {
      if (err instanceof JsonError) {
        return invalid("Invalid JSON input.");
      }
      throw err;
    }
    return evaluateIntake(record, mode, parseUtc(nowIso, "now"), options);
  }

  /* ---------- egress verifier (mirror of core/draft_verifier.py) ---------- */
  var EXIT_VERIFIED = 0;
  var EXIT_VIOLATION = 15;
  var MAX_TEXT_CHARS = 20000;
  var MAX_GRADE = new Dec(85n, -1);
  var MAX_DRAFT_WORDS = 160;
  var MAX_BRIEF_WORDS = 90;
  var CHECKS = ["promise_drift", "commitment_language", "currency_fidelity", "placeholder_integrity", "readability", "pii_echo"];
  var NUMBER_WORDS = {
    zero: 0, one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10, eleven: 11,
    twelve: 12, thirteen: 13, fourteen: 14, fifteen: 15, sixteen: 16, seventeen: 17, eighteen: 18, nineteen: 19, twenty: 20
  };
  var NUM = "(\\d+(?:\\.\\d+)?|" + Object.keys(NUMBER_WORDS).join("|") + ")";
  var DAY_RE = rx("(?<![\\w.])" + NUM + "(?:\\s*(?:-|to|or)\\s*" + NUM + ")?\\s*(?:business\\s+|working\\s+|calendar\\s+)?days?\\b", "ig");
  var SAFE_NEGATIONS_RE = rx("\\b(?:cannot|can't|can not|could not|couldn't|do not|don't|does not|doesn't|not able to|unable to|will not|won't)\\s+guarantee\\b", "g");
  var COMMITMENT_SOURCES = [
    ["COMMITMENT_APPROVED", "\\byou(?:'re| are|'ve been| have been)\\s+(?:already\\s+|now\\s+|officially\\s+)?approved\\b|\\bapproved for\\b|\\bwill be approved\\b"],
    ["COMMITMENT_APPROVAL_CONFIRMED", "\\bapproval\\s+(?:is|has been)\\s+(?:confirmed|granted|guaranteed)\\b|\\bconfirmed\\s+(?:approval|payout|benefit|eligibility)\\b"],
    ["COMMITMENT_GUARANTEE", "\\bguarantee(?:d|s)?\\b"],
    ["COMMITMENT_ELIGIBLE", "\\b(?:definitely|certainly|surely|absolutely)\\s+(?:eligible|qualify|qualified)\\b|\\byou(?:'re| are)\\s+(?:eligible|qualified)\\b|\\byou\\s+(?:will\\s+)?qualify\\b"],
    ["COMMITMENT_PAYOUT", "\\byou\\s+(?:will|are going to)\\s+(?:definitely\\s+|certainly\\s+)?(?:receive|get)\\s+(?:the|your|a|an|\\$)"],
    ["COMMITMENT_CERTAINTY", "\\b100\\s*%\\s*(?:sure|certain|guaranteed)\\b|\\bno\\s+doubt\\s+(?:you|your)\\b"]
  ];
  var COMMITMENT_PATTERNS = COMMITMENT_SOURCES.map(function (p) { return { code: p[0], re: rx(p[1], "g") }; });
  var CURRENCY_SOURCE = "\\$\\s*(\\d[\\d,.]*\\d|\\d)(\\s*[kKmM]\\b)?|(\\d[\\d,.]*\\d|\\d)\\s*(?:dollars|usd)\\b|\\$\\s*(nan|inf(?:inity)?)\\b";
  var STRICT_AMOUNT_RE = fullRx("\\d{1,3}(?:,\\d{3})+(?:\\.\\d+)?|\\d+(?:\\.\\d+)?");
  var FORMAT_CHARS_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]/gu;
  var FOLD_MAP = {
    0x2018: "'", 0x2019: "'", 0x201A: "'", 0x201B: "'", 0x2032: "'", 0x02BC: "'",
    0x201C: "\"", 0x201D: "\"", 0x201E: "\"", 0x201F: "\"", 0x2033: "\"",
    0x2010: "-", 0x2011: "-", 0x2012: "-", 0x2013: "-", 0x2014: "-", 0x2212: "-",
    0x2028: "\n", 0x2029: "\n"
  };
  var WORD_RE_SRC = "[A-Za-z0-9]+(?:['-][A-Za-z0-9]+)*";
  var MARKER = "[STAFF_VERIFY:";
  var RULES = {
    PROMISE_DRIFT_STANDARD_QUOTED: ["promise_drift", "The draft quotes the standard callback time while the queue is overloaded."],
    PROMISE_DRIFT_HONEST_ESTIMATE_MISSING: ["promise_drift", "The draft does not state the honest estimated callback time in days."],
    CURRENCY_MISMATCH: ["currency_fidelity", "A dollar figure does not equal the verified estimated monthly benefit."],
    CURRENCY_UNVERIFIABLE: ["currency_fidelity", "A dollar figure could not be verified."],
    PLACEHOLDER_MISSING: ["placeholder_integrity", "Unverified estimates exist but no staff-verify marker is present."],
    READABILITY_GRADE_EXCEEDED: ["readability", "The draft is above the reading grade ceiling."],
    DRAFT_TOO_LONG: ["readability", "The draft is above the word limit."],
    STAFF_BRIEF_TOO_LONG: ["readability", "The staff brief is above the word limit."],
    PII_PATTERN_IN_TEXT: ["pii_echo", "A personal-information pattern was detected in the text."],
    VERIFIER_INTERNAL_ERROR: ["internal", "The verifier could not complete its checks, so the text is not verified."]
  };
  COMMITMENT_PATTERNS.forEach(function (p) {
    RULES[p.code] = ["commitment_language", "The text contains commitment or eligibility-promise language."];
  });

  function violation(code, field, extra) {
    var item = { code: code, check: RULES[code][0], field: field, rule: RULES[code][1] };
    if (extra) {
      Object.keys(extra).forEach(function (k) { item[k] = extra[k]; });
    }
    return item;
  }

  // Strip invisible characters, NFKC, strip again, then fold quotes, dashes and line separators (distinct from normalizeText).
  function normalizeEgressText(text) {
    var out = text.replace(FORMAT_CHARS_RE, "");
    out = out.normalize("NFKC");
    out = out.replace(FORMAT_CHARS_RE, "");
    var folded = "";
    for (var ch of out) {
      var cp = ch.codePointAt(0);
      folded += has(FOLD_MAP, cp) ? FOLD_MAP[cp] : ch;
    }
    return folded;
  }

  function countSyllables(word) {
    var letters = word.toLowerCase().replace(/[^a-z]/g, "");
    if (!letters) {
      return 1;
    }
    var count = (letters.match(/[aeiouy]+/g) || []).length;
    if (letters.endsWith("e") && !letters.endsWith("le") && count > 1) {
      count -= 1;
    }
    return Math.max(1, count);
  }

  var SENTENCE_SPLIT_RE = rx("[.!?]+(?:\\s+|$)|\\n+");

  function readabilityStats(text) {
    var words = text.match(new RegExp(WORD_RE_SRC, "gu")) || [];
    var wordTest = new RegExp(WORD_RE_SRC, "u");
    var sentences = pyStrip(text).split(SENTENCE_SPLIT_RE).filter(function (s) { return wordTest.test(s); });
    var syllables = words.reduce(function (acc, w) { return acc + countSyllables(w); }, 0);
    var grade;
    if (!words.length) {
      grade = DEC_ZERO;
    } else {
      var sentenceCount = decFromInt(Math.max(1, sentences.length));
      var left = decDiv(decMul(new Dec(39n, -2), decFromInt(words.length)), sentenceCount);
      var right = decDiv(decMul(new Dec(118n, -1), decFromInt(syllables)), decFromInt(words.length));
      grade = decSub(decAdd(left, right), new Dec(1559n, -2));
    }
    return { words: words.length, sentences: words.length ? Math.max(1, sentences.length) : 0, syllables: syllables, grade: grade };
  }

  function quantities(text) {
    var found = [];
    DAY_RE.lastIndex = 0;
    var m;
    while ((m = DAY_RE.exec(text)) !== null) {
      [m[1], m[2]].forEach(function (group) {
        if (group === undefined) {
          return;
        }
        var word = group.toLowerCase();
        found.push(has(NUMBER_WORDS, word) ? decFromInt(NUMBER_WORDS[word]) : decParse(group));
      });
    }
    return found;
  }

  // One entry per dollar figure: a finite Dec, or null when the figure cannot be verified.
  function dollarFigures(text) {
    var figures = [];
    var re = rx(CURRENCY_SOURCE, "ig");
    var m;
    while ((m = re.exec(text)) !== null) {
      if (m[4]) {
        figures.push(null);
        continue;
      }
      var raw = m[1] || m[3] || "";
      if (m[2] || !STRICT_AMOUNT_RE.test(raw)) {
        figures.push(null);
        continue;
      }
      var value = decParse(raw.replace(/,/g, ""));
      figures.push(value instanceof Dec ? value : null);
    }
    return figures;
  }

  function resolvePayload(obj) {
    if (!isObject(obj)) {
      throw new SchemaError("'payload' must be an object.");
    }
    var inner = has(obj, "safe_for_claude_payload") ? obj.safe_for_claude_payload : obj;
    if (!isObject(inner)) {
      throw new SchemaError("'safe_for_claude_payload' must be an object.");
    }
    var win = has(inner, "callback_window") ? inner.callback_window : null;
    if (!isObject(win)) {
      throw new SchemaError("'callback_window' is required and must be an object.");
    }
    var override = has(win, "queue_overload_override") ? win.queue_overload_override : null;
    if (typeof override !== "boolean") {
      throw new SchemaError("'queue_overload_override' must be a JSON boolean.");
    }
    var standard = toDecimal(has(win, "standard_promised_days") ? win.standard_promised_days : undefined, "standard_promised_days");
    var honest = toDecimal(has(win, "honest_estimated_days") ? win.honest_estimated_days : undefined, "honest_estimated_days");
    var unverified = has(inner, "unverified_estimates") ? inner.unverified_estimates : [];
    if (!Array.isArray(unverified) || !unverified.every(function (x) { return typeof x === "string"; })) {
      throw new SchemaError("'unverified_estimates' must be a list of strings.");
    }
    var benefitRaw = has(inner, "estimated_monthly_benefit_usd") ? inner.estimated_monthly_benefit_usd : null;
    var benefit = benefitRaw === null ? null : toDecimal(benefitRaw, "estimated_monthly_benefit_usd", new Dec(1000000000n, 0));
    return { override: override, standard: standard, honest: honest, unverified: unverified, benefit: benefit };
  }

  function safeAnonymousId(obj) {
    if (isObject(obj)) {
      var inner = has(obj, "safe_for_claude_payload") ? obj.safe_for_claude_payload : obj;
      var value = isObject(inner) && has(inner, "anonymous_id") ? inner.anonymous_id : null;
      if (typeof value === "string" && /^Client_[0-9A-F]{10}$/.test(value)) {
        return value;
      }
    }
    return null;
  }

  function verifyEgress(payloadObj, draftText, staffBriefText) {
    var payload;
    try {
      payload = resolvePayload(payloadObj);
      if (typeof draftText !== "string" || cpLen(draftText) > MAX_TEXT_CHARS) {
        throw new SchemaError("'draft_text' must be a string of at most 20000 characters.");
      }
      if (staffBriefText !== null && staffBriefText !== undefined && (typeof staffBriefText !== "string" || cpLen(staffBriefText) > MAX_TEXT_CHARS)) {
        throw new SchemaError("'staff_brief_text' must be a string of at most 20000 characters.");
      }
    } catch (err) {
      if (err instanceof SchemaError) {
        return { code: EXIT_SCHEMA_ERROR, result: { status: "INVALID_RECORD", exit_code: EXIT_SCHEMA_ERROR, error: err.message } };
      }
      throw err;
    }
    try {
      return runChecks(payload, draftText, staffBriefText || "");
    } catch (err) {
      // Fail closed: an unexpected error is never a pass and never echoes input.
      var failed = {};
      CHECKS.forEach(function (name) { failed[name] = "FAIL"; });
      return {
        code: EXIT_VIOLATION,
        result: {
          status: "EGRESS_POLICY_VIOLATION",
          exit_code: EXIT_VIOLATION,
          verifier_version: VERSION,
          checks: failed,
          violations: [violation("VERIFIER_INTERNAL_ERROR", "draft_text")],
          pii_categories: [],
          metrics: {},
          boundaries: "Deterministic pattern checks only. Not a substitute for human review."
        }
      };
    }
  }

  function runChecks(payload, draftRaw, briefRaw) {
    var draftText = normalizeEgressText(draftRaw);
    var brief = normalizeEgressText(briefRaw);
    var normalizedFields = [];
    if (draftRaw !== draftText) {
      normalizedFields.push("draft_text");
    }
    if (briefRaw !== brief) {
      normalizedFields.push("staff_brief_text");
    }
    var texts = [["draft_text", draftText], ["staff_brief_text", brief]];
    var violations = [];
    var checks = {};
    CHECKS.forEach(function (name) { checks[name] = "PASS"; });

    if (payload.override) {
      var qs = quantities(draftText);
      if (qs.some(function (q) { return decCmp(q, payload.standard) === 0; })) {
        violations.push(violation("PROMISE_DRIFT_STANDARD_QUOTED", "draft_text"));
      }
      if (!qs.some(function (q) { return decCmp(q, payload.honest) === 0; })) {
        violations.push(violation("PROMISE_DRIFT_HONEST_ESTIMATE_MISSING", "draft_text"));
      }
    } else {
      checks.promise_drift = "NOT_APPLICABLE";
    }

    texts.forEach(function (pair) {
      var cleaned = pair[1].toLowerCase().replace(SAFE_NEGATIONS_RE, " ");
      COMMITMENT_PATTERNS.forEach(function (p) {
        var hits = (cleaned.match(p.re) || []).length;
        if (hits) {
          violations.push(violation(p.code, pair[0], { count: hits }));
        }
      });
    });

    texts.forEach(function (pair) {
      dollarFigures(pair[1]).forEach(function (figure) {
        if (figure === null) {
          violations.push(violation("CURRENCY_UNVERIFIABLE", pair[0]));
        } else if (payload.benefit === null || decCmp(figure, payload.benefit) !== 0) {
          violations.push(violation("CURRENCY_MISMATCH", pair[0]));
        }
      });
    });

    if (payload.unverified.length) {
      if (draftText.indexOf(MARKER) < 0 && brief.indexOf(MARKER) < 0) {
        violations.push(violation("PLACEHOLDER_MISSING", "draft_text"));
      }
    } else {
      checks.placeholder_integrity = "NOT_APPLICABLE";
    }

    var draftStats = readabilityStats(draftText);
    var briefStats = readabilityStats(brief);
    if (decCmp(draftStats.grade, MAX_GRADE) > 0) {
      violations.push(violation("READABILITY_GRADE_EXCEEDED", "draft_text"));
    }
    if (draftStats.words > MAX_DRAFT_WORDS) {
      violations.push(violation("DRAFT_TOO_LONG", "draft_text"));
    }
    if (briefStats.words > MAX_BRIEF_WORDS) {
      violations.push(violation("STAFF_BRIEF_TOO_LONG", "staff_brief_text"));
    }

    var categories = [];
    texts.forEach(function (pair) {
      var labels = piiLabels(pair[1]);
      if (labels.length) {
        violations.push(violation("PII_PATTERN_IN_TEXT", pair[0], { count: labels.length }));
        labels.forEach(function (l) { categories.push(l); });
      }
    });
    categories = uniq(categories).sort();

    violations.forEach(function (item) { checks[item.check] = "FAIL"; });
    var code = violations.length ? EXIT_VIOLATION : EXIT_VERIFIED;
    return {
      code: code,
      result: {
        status: violations.length ? "EGRESS_POLICY_VIOLATION" : "EGRESS_VERIFIED",
        exit_code: code,
        verifier_version: VERSION,
        checks: checks,
        violations: violations,
        pii_categories: categories,
        metrics: {
          draft_word_count: draftStats.words,
          draft_fk_grade: q2(draftStats.grade),
          staff_brief_word_count: briefStats.words,
          normalized_fields: normalizedFields
        },
        boundaries: "Deterministic pattern checks only. Not a substitute for human review."
      }
    };
  }

  // Harness entry: JSON text of {"payload": ..., "draft_text": ..., "staff_brief_text": ... or null}.
  function verifyEgressText(jsonText) {
    var data = parseJson(jsonText);
    return verifyEgress(data.payload, has(data, "draft_text") ? data.draft_text : undefined, has(data, "staff_brief_text") ? data.staff_brief_text : null);
  }

  /* ---------- in-memory CSV adapter (mirror of core/csv_ingest.py) ---------- */
  var MAX_BYTES = 5 * 1024 * 1024;
  var MAX_ROWS = 10000;
  var MAX_EXTRA_CHARS = 2000;
  var FIELD_ALIASES = {
    case_ref: ["case reference", "case ref", "case id", "record id"],
    program_type: ["program type", "program", "service requested"],
    client_name: ["client name", "name", "full name"],
    household_size: ["household size", "number in household"],
    state_or_county: ["state or county", "county", "location", "state"],
    documents_provided: ["documents provided", "documents"],
    intake_notes: ["intake notes", "notes", "additional notes"],
    human_safety_screened: ["human safety screened", "safety screened", "screened by staff"],
    sensitivity: ["sensitivity"],
    estimated_monthly_benefit_usd: ["estimated monthly benefit usd", "estimated monthly benefit", "estimated benefit"],
    unverified_fields: ["unverified fields", "assumed fields"],
    current_backlog_days: ["queue backlog days", "current backlog days", "backlog days"],
    as_of_utc: ["queue as of utc", "queue as of", "as of utc"]
  };
  var ALIAS_LOOKUP = {};
  Object.keys(FIELD_ALIASES).forEach(function (field) {
    FIELD_ALIASES[field].forEach(function (alias) { ALIAS_LOOKUP[alias] = field; });
  });
  var TRUE_WORDS = ["yes", "y", "true", "1"];
  var FALSE_WORDS = ["no", "n", "false", "0", ""];

  function CsvError(message) {
    this.message = message;
  }

  function csvKey(text) {
    return pyStrip(text.toLowerCase().replace(/[^a-z0-9]+/g, " "));
  }

  function snake(text) {
    return text.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "");
  }

  function rowLabel(index, salt) {
    return "ROW_" + sha256Hex((salt || "") + "ROW:" + index).slice(0, 10).toUpperCase();
  }

  // csv "excel" dialect: comma, double quote, doubled quotes, CR/LF/CRLF terminators; blank lines give [].
  function parseCsvRows(text) {
    var src = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
    var rows = [];
    var row = [];
    var field = "";
    var inQuotes = false;
    var atStart = true;
    var lineHasChars = false;
    for (var i = 0; i < src.length; i++) {
      var ch = src[i];
      if (inQuotes) {
        if (ch === "\"") {
          if (src[i + 1] === "\"") {
            field += "\"";
            i++;
          } else {
            inQuotes = false;
          }
        } else {
          field += ch;
        }
        continue;
      }
      if (ch === "\"" && atStart) {
        inQuotes = true;
        atStart = false;
        lineHasChars = true;
      } else if (ch === ",") {
        row.push(field);
        field = "";
        atStart = true;
        lineHasChars = true;
      } else if (ch === "\r" || ch === "\n") {
        if (ch === "\r" && src[i + 1] === "\n") {
          i++;
        }
        if (lineHasChars) {
          row.push(field);
        }
        rows.push(row);
        row = [];
        field = "";
        atStart = true;
        lineHasChars = false;
      } else {
        field += ch;
        atStart = false;
        lineHasChars = true;
      }
    }
    if (lineHasChars) {
      row.push(field);
      rows.push(row);
    }
    return rows;
  }

  function splitList(value) {
    var parts = value.indexOf(";") >= 0 ? value.split(";") : value.split(",");
    return parts.map(pyStrip).filter(function (p) { return p; });
  }

  function buildHeaderMap(fieldnames) {
    if (!fieldnames || !fieldnames.length) {
      throw new CsvError("The CSV has no header row.");
    }
    var mapping = new Map();
    var seen = {};
    fieldnames.forEach(function (header) {
      var norm = csvKey(header || "");
      if (norm === "timestamp") {
        mapping.set(header, "@ignore");
        return;
      }
      var field = has(ALIAS_LOOKUP, norm) ? ALIAS_LOOKUP[norm] : null;
      if (field === null) {
        mapping.set(header, "");
        return;
      }
      if (has(seen, field)) {
        throw new CsvError("Two columns map to the same intake field.");
      }
      seen[field] = true;
      mapping.set(header, field);
    });
    if (!has(seen, "case_ref") || !has(seen, "program_type")) {
      throw new CsvError("The CSV must have case reference and program type columns.");
    }
    return mapping;
  }

  // Returns { headerMap, rows } where each row is a Map from header to cell, or throws CsvError.
  function readCsv(text, byteLength) {
    var size = byteLength === undefined ? utf8Bytes(text).length : byteLength;
    if (size > MAX_BYTES) {
      throw new CsvError("The CSV file is too large.");
    }
    var raw = parseCsvRows(text);
    var fieldnames = raw.length ? raw[0] : null;
    var headerMap = buildHeaderMap(fieldnames);
    var rows = [];
    for (var r = 1; r < raw.length; r++) {
      var cells = raw[r];
      if (!cells.length) {
        continue;
      }
      var row = new Map();
      fieldnames.forEach(function (name, idx) {
        row.set(name, idx < cells.length ? cells[idx] : "");
      });
      if (cells.length > fieldnames.length) {
        row.set(null, cells.slice(fieldnames.length));
      }
      rows.push(row);
      if (rows.length > MAX_ROWS) {
        throw new CsvError("The CSV has too many rows.");
      }
    }
    return { headerMap: headerMap, rows: rows };
  }

  function rowToRecord(row, headerMap) {
    if (row.has(null)) {
      throw new CsvError("A row has more cells than the header.");
    }
    var record = { intake_notes: "" };
    var queue = {};
    var hasQueue = false;
    row.forEach(function (raw, header) {
      var field = headerMap.has(header) ? headerMap.get(header) : "";
      var value = pyStrip(raw || "");
      if (field === "@ignore") {
        return;
      }
      if (field === "") {
        var name = snake(header || "");
        if (value && name) {
          record["csv_extra_" + name] = Array.from(value).slice(0, MAX_EXTRA_CHARS).join("");
        }
        return;
      }
      if (field === "case_ref") {
        record.case_ref = value;
      } else if (field === "program_type") {
        record.program_type = snake(value);
      } else if (field === "client_name" && value) {
        record.client_name = value;
      } else if (field === "household_size" && value) {
        record.household_size = /^\p{Nd}{1,3}$/u.test(value) ? new JNum(String(parseInt(asciiDigits(value), 10)), true) : value;
      } else if (field === "state_or_county" && value) {
        record.state_or_county = value;
      } else if (field === "documents_provided") {
        record.documents_provided = splitList(value).map(snake).filter(function (s) { return s; });
      } else if (field === "intake_notes") {
        record.intake_notes = value;
      } else if (field === "human_safety_screened") {
        var lowered = value.toLowerCase();
        record.human_safety_screened = TRUE_WORDS.indexOf(lowered) >= 0 ? true : (FALSE_WORDS.indexOf(lowered) >= 0 ? false : value);
      } else if (field === "sensitivity" && value) {
        record.sensitivity = value.toUpperCase();
      } else if (field === "estimated_monthly_benefit_usd" && value) {
        record.estimated_monthly_benefit_usd = pyStrip(value.replace(/\$/g, "").replace(/,/g, ""));
      } else if (field === "unverified_fields" && value) {
        var prov = {};
        splitList(value).map(snake).filter(function (s) { return s; }).forEach(function (s) { prov[s] = "ASSUMED"; });
        record.field_provenance = prov;
      } else if ((field === "current_backlog_days" || field === "as_of_utc") && value) {
        queue[field === "as_of_utc" ? "as_of_utc" : "current_backlog_days"] = value;
        hasQueue = true;
      }
    });
    if (hasQueue) {
      record.queue_metrics = queue;
    }
    return record;
  }

  function evaluateRow(row, headerMap, mode, nowUs, options) {
    var record;
    try {
      record = rowToRecord(row, headerMap);
    } catch (err) {
      if (err instanceof CsvError) {
        return invalid(err.message);
      }
      throw err;
    }
    try {
      return evaluateIntake(record, mode, nowUs, options);
    } catch (err) {
      return invalid("Internal evaluation error");
    }
  }

  function buildDigest(items, mode, salt) {
    var counts = {
      total_rows_scanned: items.length, ready_for_caseworker: 0, missing_info_holds: 0, privacy_scrubbed_cases: 0,
      human_safety_screen_required: 0, urgent_crisis_escalations: 0, broken_or_unreadable_rows: 0,
      overloaded_queue_cases: 0, stale_queue_snapshots: 0, duplicate_cases_skipped: 0
    };
    var missingCounter = {};
    var urgent = [];
    var broken = [];
    var rowsOut = [];
    var waits = [];
    var seen = {};
    items.forEach(function (item) {
      var index = item.index, code = item.code, result = item.result;
      var label = rowLabel(index, salt);
      if (code === EXIT_SCHEMA_ERROR) {
        counts.broken_or_unreadable_rows += 1;
        broken.push({ row: label, reason: String(has(result, "error") ? result.error : "Schema validation error") });
        return;
      }
      if (code === EXIT_CRISIS_ESCALATION) {
        counts.urgent_crisis_escalations += 1;
        urgent.push({ row: label, anonymous_id: result.anonymous_id, crisis_signals: result.crisis_signals, action: "IMMEDIATE_LIVE_HUMAN_SUPERVISOR_ESCALATION" });
        rowsOut.push({ row: label, anonymous_id: result.anonymous_id, program_type: result.program_type, zone: "RED", status: result.status,
          exit_code: code, honest_estimated_days: null, missing_document_count: null });
        return;
      }
      var payload = result.safe_for_claude_payload;
      var anon = payload.anonymous_id;
      if (has(seen, anon)) {
        counts.duplicate_cases_skipped += 1;
        return;
      }
      seen[anon] = true;
      var missing = payload.missing_documents;
      missing.forEach(function (doc) { missingCounter[doc] = (missingCounter[doc] || 0) + 1; });
      var win = payload.callback_window;
      waits.push(decParse(win.honest_estimated_days));
      var overloaded = !!win.queue_overload_override;
      counts.overloaded_queue_cases += overloaded ? 1 : 0;
      counts.stale_queue_snapshots += win.queue_metrics_stale ? 1 : 0;
      var zone;
      if (code === EXIT_PASS) {
        counts.ready_for_caseworker += 1;
        zone = "GREEN";
      } else if (code === EXIT_PRIVACY_SCRUBBED) {
        counts.privacy_scrubbed_cases += 1;
        counts.missing_info_holds += result.caseworker_queue_protected ? 1 : 0;
        counts.human_safety_screen_required += result.human_safety_screen_required ? 1 : 0;
        zone = "YELLOW";
      } else if (code === EXIT_HUMAN_SCREEN_REQUIRED) {
        counts.human_safety_screen_required += 1;
        zone = "YELLOW";
      } else if (code === EXIT_MISSING_INFO) {
        counts.missing_info_holds += 1;
        zone = "YELLOW";
      } else {
        zone = "RED";
      }
      if (overloaded) {
        zone = "RED";
      } else if (win.queue_metrics_stale && zone === "GREEN") {
        zone = "YELLOW";
      }
      rowsOut.push({ row: label, anonymous_id: anon, program_type: payload.program_type, zone: zone, status: result.status, exit_code: code,
        honest_estimated_days: win.honest_estimated_days, queue_overload_override: overloaded, queue_metrics_stale: win.queue_metrics_stale,
        missing_document_count: missing.length });
    });
    var recurring = Object.keys(missingCounter).sort(function (a, b) {
      return missingCounter[b] - missingCounter[a] || (a < b ? -1 : a > b ? 1 : 0);
    }).map(function (doc) {
      return { document: doc, missing_count: missingCounter[doc], upstream_form_fix_recommended: missingCounter[doc] >= 2 };
    });
    var status;
    if (counts.urgent_crisis_escalations || counts.broken_or_unreadable_rows || counts.overloaded_queue_cases) {
      status = "RED";
    } else if (counts.missing_info_holds || counts.privacy_scrubbed_cases || counts.human_safety_screen_required || counts.stale_queue_snapshots) {
      status = "YELLOW";
    } else {
      status = "GREEN";
    }
    var bottleneck;
    if (counts.urgent_crisis_escalations) {
      bottleneck = "IMMEDIATE_CRISIS_HANDOFF_REQUIRED";
    } else if (counts.broken_or_unreadable_rows) {
      bottleneck = "BROKEN_DATA_CONNECTOR_OR_BAD_EXPORTS";
    } else if (counts.overloaded_queue_cases) {
      bottleneck = "DOWNSTREAM_CASEWORKER_QUEUE_OVERLOAD";
    } else if (counts.human_safety_screen_required) {
      bottleneck = "UNSCREENED_FREE_TEXT_AWAITING_HUMAN_SAFETY_SCREEN";
    } else if (counts.stale_queue_snapshots) {
      bottleneck = "STALE_QUEUE_METRICS";
    } else if (recurring.length && recurring[0].missing_count >= 2) {
      bottleneck = "RECURRING_MISSING_DOC: " + recurring[0].document;
    } else {
      bottleneck = "FLOW_HEALTHY_NO_ACTIVE_BOTTLENECK";
    }
    var maxWait = DEC_ZERO;
    var total = DEC_ZERO;
    waits.forEach(function (w, i) {
      maxWait = i === 0 || decCmp(w, maxWait) > 0 ? w : maxWait;
      total = decAdd(total, w);
    });
    return {
      report_type: "QUEUE_SENSOR_DIGEST",
      row_labels: "ROW_<SHA-256 prefix of the row position>; client data and row numbers are never emitted",
      mode: normalizeMode(mode),
      sensor_status: status,
      primary_bottleneck_signal: bottleneck,
      summary_counts: counts,
      queue_health: {
        max_honest_estimated_days: waits.length ? q1(maxWait) : "0.0",
        avg_honest_estimated_days: waits.length ? q1(decDiv(total, decFromInt(waits.length))) : "0.0",
        downstream_capacity_warning: counts.overloaded_queue_cases > 0
      },
      urgent_crisis_alerts: urgent,
      broken_or_unreadable_records: broken,
      top_recurring_missing_documents: recurring,
      cases: rowsOut
    };
  }

  // Whole-file helper: CSV text in, per-row results and a digest out (never throws on bad CSV).
  function evaluateCsv(text, mode, nowIso, options) {
    var salt = (options && options.salt) || "";
    var nowUs = parseUtc(nowIso, "now");
    var parsed;
    try {
      parsed = readCsv(text, options && options.byteLength);
    } catch (err) {
      if (err instanceof CsvError) {
        return { error: invalid(err.message), rows: [], digest: null };
      }
      throw err;
    }
    var items = parsed.rows.map(function (row, i) {
      var out = evaluateRow(row, parsed.headerMap, mode, nowUs, options);
      return { index: i + 1, code: out.code, result: out.result };
    });
    return { error: null, rows: items, digest: buildDigest(items, mode, salt) };
  }

  return {
    VERSION: VERSION,
    sha256Hex: sha256Hex,
    normalizeText: normalizeText,
    normalizeEgressText: normalizeEgressText,
    piiLabels: piiLabels,
    detectCrisis: detectCrisis,
    makeAnonymousId: makeAnonymousId,
    fileLabel: fileLabel,
    rowLabel: rowLabel,
    sanitizeLocation: sanitizeLocation,
    parseUtc: parseUtc,
    parseJson: parseJson,
    canonical: canonical,
    evaluateIntake: evaluateIntake,
    evaluateIntakeText: evaluateIntakeText,
    verifyEgress: verifyEgress,
    verifyEgressText: verifyEgressText,
    readabilityStats: readabilityStats,
    countSyllables: countSyllables,
    safeAnonymousId: safeAnonymousId,
    readCsv: readCsv,
    rowToRecord: rowToRecord,
    evaluateRow: evaluateRow,
    evaluateCsv: evaluateCsv,
    buildDigest: buildDigest,
    q1: function (text) { return q1(decParse(text)); },
    q2: function (text) { return q2(decParse(text)); },
    decStr: function (text) { return decStr(decParse(text)); }
  };
});
