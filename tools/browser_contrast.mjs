// Runs in the page. Returns text and placeholder colors that fall below WCAG AA.
export function auditContrast(rootSelector) {
    const roots = rootSelector ? [...document.querySelectorAll(rootSelector)].filter((node) => node.getClientRects().length) : [document.body];
    const root = roots[roots.length - 1] || document.body;
    const parse = (value) => {
        const match = String(value || '').match(/rgba?\(([^)]+)\)/);
        if (!match) return null;
        const parts = match[1].split(/[\s,/]+/).filter(Boolean).map(Number);
        return { r: parts[0], g: parts[1], b: parts[2], a: parts.length > 3 ? parts[3] : 1 };
    };
    const white = { r: 255, g: 255, b: 255, a: 1 };
    const blend = (top, bottom) => {
        const alpha = top.a + bottom.a * (1 - top.a);
        if (alpha === 0) return { r: 0, g: 0, b: 0, a: 0 };
        const mix = (key) => (top[key] * top.a + bottom[key] * bottom.a * (1 - top.a)) / alpha;
        return { r: mix('r'), g: mix('g'), b: mix('b'), a: alpha };
    };
    const channel = (value) => {
        const v = value / 255;
        return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
    };
    const luminance = (c) => 0.2126 * channel(c.r) + 0.7152 * channel(c.g) + 0.0722 * channel(c.b);
    const contrast = (a, b) => {
        const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
        return (hi + 0.05) / (lo + 0.05);
    };
    const hex = (c) => `#${[c.r, c.g, c.b].map((v) => Math.round(v).toString(16).padStart(2, '0')).join('')}`;
    const backgrounds = (element) => {
        const layers = [];
        let base = null;
        for (let node = element; node && node.nodeType === 1; node = node.parentElement) {
            const style = getComputedStyle(node);
            const color = parse(style.backgroundColor);
            const image = style.backgroundImage;
            if (image && image.includes('gradient')) {
                const stops = (image.match(/rgba?\([^)]+\)/g) || []).map(parse).filter(Boolean);
                // Faint glows layered over an opaque gradient do not decide legibility; the opaque stops do.
                const opaque = stops.filter((stop) => stop.a >= 0.99);
                if (opaque.length) {
                    base = opaque;
                    break;
                }
            }
            if (color && color.a > 0) {
                if (color.a >= 1) {
                    base = [color];
                    break;
                }
                layers.push(color);
            }
        }
        if (!base) base = [white];
        return base.map((start) => layers.slice().reverse().reduce((acc, layer) => blend(layer, acc), start));
    };
    const opacity = (element) => {
        let value = 1;
        for (let node = element; node && node.nodeType === 1; node = node.parentElement) {
            value *= Number(getComputedStyle(node).opacity || 1);
        }
        return value;
    };
    const describe = (element) => {
        const parts = [];
        for (let node = element; node && node.nodeType === 1 && parts.length < 4; node = node.parentElement) {
            const testId = node.getAttribute('data-testid');
            let label = node.tagName.toLowerCase();
            if (testId) label += `[data-testid=${testId}]`;
            else if (node.id) label += `#${node.id}`;
            else if (typeof node.className === 'string' && node.className.trim()) label += `.${node.className.trim().split(/\s+/).slice(0, 3).join('.')}`;
            parts.unshift(label);
            if (testId || node.id) break;
        }
        return parts.join(' > ');
    };
    const visible = (element) => {
        if (element.checkVisibility && !element.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
        const rect = element.getBoundingClientRect();
        return rect.width > 1 && rect.height > 1;
    };
    const failures = [];
    const small = [];
    let checked = 0;
    const check = (element, text, foreground, extra = {}) => {
        const style = getComputedStyle(element);
        const size = parseFloat(style.fontSize);
        const weight = Number(style.fontWeight) || 400;
        const large = size >= 24 || (size >= 18.66 && weight >= 700);
        const required = large ? 3 : 4.5;
        const fg = parse(foreground);
        if (!fg) return;
        fg.a *= opacity(element);
        const colors = backgrounds(element);
        const ratios = colors.map((color) => contrast(blend(fg, color), color));
        const ratio = Math.min(...ratios);
        const worst = colors[ratios.indexOf(ratio)];
        checked += 1;
        if (size < 12) small.push({ text: text.slice(0, 60), size, where: describe(element) });
        if (ratio < required) {
            failures.push({
                text: text.slice(0, 90),
                ratio: Math.round(ratio * 100) / 100,
                required,
                fg: hex(blend(fg, worst)),
                bg: hex(worst),
                size,
                weight,
                // WCAG exempts inactive controls from the contrast minimum.
                disabled: Boolean(element.closest('[disabled], [aria-disabled="true"]')),
                where: describe(element),
                ...extra,
            });
        }
    };
    const seen = new Set();
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
        const node = walker.currentNode;
        const text = (node.textContent || '').replace(/\s+/g, ' ').trim();
        const element = node.parentElement;
        if (!text || !element || seen.has(element) || ['SCRIPT', 'STYLE', 'NOSCRIPT', 'OPTION'].includes(element.tagName)) continue;
        seen.add(element);
        if (!visible(element)) continue;
        const style = getComputedStyle(element);
        check(element, text, element instanceof SVGElement ? style.fill : style.color);
    }
    for (const field of root.querySelectorAll('input[placeholder], textarea[placeholder]')) {
        if (field.value || !visible(field)) continue;
        check(field, `placeholder: ${field.placeholder}`, getComputedStyle(field, '::placeholder').color, { placeholder: true });
    }
    // Report bodies and code blocks show saved data as written, so only app copy is checked for wording.
    const copy = [];
    const copyWalker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    while (copyWalker.nextNode()) {
        const node = copyWalker.currentNode;
        const element = node.parentElement;
        const piece = (node.textContent || '').replace(/\s+/g, ' ').trim();
        if (!piece || !element || element.closest('pre, code, textarea, script, style, noscript')) continue;
        if (!visible(element.closest('select') || element)) continue;
        copy.push(piece);
    }
    // A label that wraps a button gives the button the label's name and clicks it when the label is clicked.
    const nestedControls = [...root.querySelectorAll('label button, label a[href]')].filter(visible).map(describe);
    return { checked, failures, small, copy, nestedControls, text: (root.innerText || '').replace(/\n{3,}/g, '\n\n').trim() };
}
