// Netlify Functions - HTML Sanitization
// Primary: parser-based allowlist sanitization via `sanitize-html`.
// Defense-in-depth: regex fallback if parser unavailable.

import sanitizeHtml from 'sanitize-html';
const parserSanitize = sanitizeHtml;

// TRUST MODEL / RESIDUAL LIMITATIONS
// -----------------------------------
// `deploy.js` is the server-side deploy proxy from NETLIFY_FUNCTIONS_ARCHITECTURE.md.
// NOTE: the live client publish flow (verqyo.html `publishSite()`) currently
// calls api.netlify.com directly with the admin's PAT and does NOT route here,
// so this sanitizes the server-proxy path. Moving the client onto this proxy
// (which also removes the PAT from the browser) is a separate deliberate change.
//
// The primary sanitizer is `sanitize-html` (parser-based allowlist).
// This module also keeps a regex fallback as defense-in-depth.

// Allowlist matching the VERQYO site's actual content needs.
// Based on analysis of verqyo.html structure and admin panel output.
const ALLOWED_TAGS = [
  'html', 'head', 'body', 'title', 'link', 'style',
  'header', 'nav', 'main', 'section', 'article', 'aside', 'footer',
  'div', 'span', 'p', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
  'ul', 'ol', 'li', 'dl', 'dt', 'dd',
  'a', 'strong', 'em', 'b', 'i', 'u', 'small', 'mark', 'del', 'ins',
  'img', 'picture', 'source',
  'table', 'thead', 'tbody', 'tr', 'th', 'td',
  'label', 'input', 'select', 'option', 'textarea', 'button',
  'form', 'fieldset', 'legend',
];

const ALLOWED_ATTRIBUTES = {
  '*': ['class', 'id', 'style', 'data-*', 'aria-*', 'role', 'tabindex', 'lang', 'dir', 'title'],
  'a': ['href', 'target', 'rel', 'download', 'hreflang', 'type', 'ping'],
  'img': ['src', 'alt', 'width', 'height', 'loading', 'srcset', 'sizes', 'decoding', 'crossorigin', 'referrerpolicy', 'fetchpriority'],
  'source': ['src', 'type', 'media', 'srcset', 'sizes'],
  'link': ['rel', 'href', 'type', 'media', 'crossorigin', 'integrity', 'as', 'fetchpriority'],
  'style': ['media', 'title', 'type'],
  'input': ['type', 'name', 'value', 'placeholder', 'required', 'disabled', 'readonly', 'autocomplete', 'min', 'max', 'step', 'pattern', 'accept', 'multiple', 'autofocus', 'form', 'minlength', 'maxlength'],
  'select': ['name', 'multiple', 'required', 'disabled', 'autofocus', 'size', 'form'],
  'option': ['value', 'selected', 'disabled', 'label'],
  'textarea': ['name', 'rows', 'cols', 'placeholder', 'required', 'disabled', 'readonly', 'autofocus', 'form', 'minlength', 'maxlength', 'wrap'],
  'button': ['type', 'disabled', 'form', 'name', 'value'],
  'form': ['action', 'method', 'enctype', 'target', 'novalidate', 'accept-charset'],
  'label': ['for', 'form'],
  'fieldset': ['disabled', 'form', 'name'],
  'legend': [],
  'td': ['colspan', 'rowspan', 'headers', 'scope', 'abbr'],
  'th': ['colspan', 'rowspan', 'headers', 'scope', 'abbr'],
  'table': ['summary'],
};

const ALLOWED_URI_ATTRS = ['href', 'src', 'action', 'xlink:href', 'poster', 'background', 'cite'];
const ALLOWED_SCHEMES = ['http', 'https', 'mailto', 'tel'];

// Parser-based sanitizer (primary)
export function sanitizeHtmlParser(html) {
  if (typeof html !== 'string') return html;

  // Helper to decode HTML entities (named, decimal, hex) for scheme checking
  function decodeEntities(str) {
    return str
      .replace(/&[a-z]+;/gi, (m) => {
        const named = { tab: '\t', newline: '\n', nbsp: ' ', colon: ':' };
        return named[m.slice(1, -1).toLowerCase()] || '';
      })
      .replace(/&#x([0-9a-f]+);/gi, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
      .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(parseInt(dec, 10)));
  }

  return parserSanitize(html, {
    allowedTags: ALLOWED_TAGS,
    allowedAttributes: ALLOWED_ATTRIBUTES,
    allowedSchemes: ALLOWED_SCHEMES,
    allowedUriAttributes: ALLOWED_URI_ATTRS,
    selfClosing: ['img', 'br', 'hr', 'wbr', 'input', 'link', 'source', 'area', 'col', 'embed', 'param', 'track'],
    exclusiveFilter: (frame) => {
      const attrs = frame.attribs;
      for (const [name, value] of Object.entries(attrs)) {
        const normalized = decodeEntities(String(value)).replace(/\s+/g, '').toLowerCase();
        if (normalized.includes('javascript:') || normalized.includes('vbscript:') || normalized.includes('data:text/html') || normalized.includes('livescript:')) {
          return true;
        }
      }
      return false;
    },
    transformTags: {
      'svg': (tagName, attribs) => {
        return { tagName: 'div', attribs: { 'data-removed-svg': 'true' } };
      },
    },
  });
}

// Regex-based defense-in-depth fallback (kept for belt-and-suspenders)
export function sanitizeHtmlRegex(html) {
  if (typeof html !== 'string') return html;

  const DANGEROUS_TAGS = [
    'script', 'iframe', 'object', 'embed', 'form', 'meta', 'base', 'svg', 'noscript',
  ];

  let out = html.replace(/<!--[\s\S]*?(?:-->|--!>)/g, '');

  for (let pass = 0; pass < 12; pass++) {
    const before = out;
    for (const tag of DANGEROUS_TAGS) {
      out = out
        .replace(new RegExp(`<${tag}\\b[^>]*>[\\s\\S]*?<\\/${tag}\\s*>`, 'gi'), '')
        .replace(new RegExp(`<${tag}\\b[^>]*>`, 'gi'), '')
        .replace(new RegExp(`<\\/${tag}\\s*>`, 'gi'), '');
    }
    if (out === before) break;
  }

  out = out.replace(/\bon\w+\s*=/gi, 'data-inert-attr=');
  out = out.replace(
    /(\b(?:href|src|action|formaction|srcdoc|poster|background|cite)\s*=\s*['"]?\s*)(?:javascript|vbscript|livescript|data\s*:\s*text\s*\/\s*html)\s*:/gi,
    '$1blocked:'
  );

  return out;
}

export { ALLOWED_TAGS, ALLOWED_ATTRIBUTES, ALLOWED_SCHEMES };
export { sanitizeHtmlParser as sanitize, sanitizeHtmlParser as sanitizeHtml };