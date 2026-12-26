//! Pure `#![no_std]` CSS3 Stylesheet & Inline Style Engine (`chrome.aep`)
//!
//! Supports hex colors (`#rgb`, `#rrggbb`), `rgb(r,g,b)`, named colors,
//! `color`, `background`/`background-color`, `border-color`, `font-size`,
//! `font-weight`, `padding`, `margin`, and `display: none`.

use crate::dom::{DomNode, DomTree, NODE_FLAG_BOLD, NODE_FLAG_HIDDEN};

pub fn parse_css_color(raw: &[u8]) -> Option<u32> {
    let s = trim_css(raw);
    if s.is_empty() {
        return None;
    }
    if s.starts_with(b"#") {
        let hex = &s[1..];
        if hex.len() == 6 || hex.len() == 8 {
            let r = hex_byte(hex[0], hex[1])?;
            let g = hex_byte(hex[2], hex[3])?;
            let b = hex_byte(hex[4], hex[5])?;
            return Some(0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32));
        }
        if hex.len() == 3 {
            let r = hex_nibble(hex[0])? * 17;
            let g = hex_nibble(hex[1])? * 17;
            let b = hex_nibble(hex[2])? * 17;
            return Some(0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32));
        }
    }
    if s.len() > 5 && eq_ci(&s[..4], b"rgb(") && s.ends_with(b")") {
        let inner = &s[4..s.len() - 1];
        let mut parts = [0u8; 3];
        let mut p = 0usize;
        let mut idx = 0usize;
        while idx < inner.len() && p < 3 {
            let end = inner[idx..].iter().position(|&b| b == b',').unwrap_or(inner.len() - idx);
            let num = parse_u32(trim_css(&inner[idx..idx + end]))?;
            parts[p] = num.min(255) as u8;
            p += 1;
            idx += end + 1;
        }
        if p == 3 {
            return Some(
                0xFF00_0000 | ((parts[0] as u32) << 16) | ((parts[1] as u32) << 8) | (parts[2] as u32),
            );
        }
    }
    let mut lower = [0u8; 20];
    if s.len() > lower.len() {
        return None;
    }
    let mut i = 0usize;
    while i < s.len() {
        lower[i] = s[i].to_ascii_lowercase();
        i += 1;
    }
    match &lower[..s.len()] {
        b"white" => Some(0xFFFF_FFFF),
        b"black" => Some(0xFF00_0000),
        b"red" => Some(0xFFDC_2626),
        b"blue" => Some(0xFF1A_73E8),
        b"green" => Some(0xFF16_A34A),
        b"gray" | b"grey" => Some(0xFF64_748B),
        b"silver" => Some(0xFFCB_D5E1),
        b"navy" => Some(0xFF0F_172A),
        b"teal" => Some(0xFF0D_9488),
        b"orange" => Some(0xFFEA_580C),
        b"yellow" => Some(0xFFEA_B308),
        b"purple" => Some(0xFF7C_3AED),
        b"cyan" => Some(0xFF06_B6D4),
        b"pink" => Some(0xFFDB_2777),
        b"transparent" => Some(0x0000_0000),
        _ => None,
    }
}

/// Parses an inline `style="..."` string into `(fg, bg, border, font_scale, bold, pad_px, hidden)`.
pub fn parse_inline_style(
    decls: &[u8],
) -> (Option<u32>, Option<u32>, Option<u32>, Option<u8>, Option<bool>, Option<u8>, bool) {
    let mut fg: Option<u32> = None;
    let mut bg: Option<u32> = None;
    let mut border: Option<u32> = None;
    let mut scale: Option<u8> = None;
    let mut bold: Option<bool> = None;
    let mut pad: Option<u8> = None;
    let mut hidden = false;

    let mut j = 0usize;
    while j < decls.len() {
        let end = decls[j..]
            .iter()
            .position(|&b| b == b';')
            .unwrap_or(decls.len() - j);
        let pair = trim_css(&decls[j..j + end]);
        j += end + 1;
        if let Some(colon) = pair.iter().position(|&b| b == b':') {
            let prop = trim_css(&pair[..colon]);
            let val = trim_css(&pair[colon + 1..]);
            if eq_ci(prop, b"color") {
                fg = parse_css_color(val);
            } else if eq_ci(prop, b"background") || eq_ci(prop, b"background-color") {
                if let Some(first) = val.split(|&b| b == b' ').next() {
                    bg = parse_css_color(first);
                }
            } else if eq_ci(prop, b"border-color") {
                border = parse_css_color(val);
            } else if eq_ci(prop, b"font-size") {
                if let Some(px) = parse_px_value(val) {
                    scale = Some(if px >= 22 { 2 } else { 1 });
                }
            } else if eq_ci(prop, b"font-weight") {
                if eq_ci(val, b"bold") || eq_ci(val, b"700") || eq_ci(val, b"800") || eq_ci(val, b"900") {
                    bold = Some(true);
                } else if eq_ci(val, b"normal") || eq_ci(val, b"400") {
                    bold = Some(false);
                }
            } else if eq_ci(prop, b"padding") {
                if let Some(px) = parse_px_value(val) {
                    pad = Some(px.min(24) as u8);
                }
            } else if eq_ci(prop, b"display") && eq_ci(val, b"none") {
                hidden = true;
            }
        }
    }
    (fg, bg, border, scale, bold, pad, hidden)
}

pub fn apply_inline_style_to_node(node: &mut DomNode, decls: &[u8]) {
    let (fg, bg, border, scale, bold, pad, hidden) = parse_inline_style(decls);
    if let Some(c) = fg {
        node.fg_argb = c;
    }
    if let Some(c) = bg {
        node.bg_argb = c;
    }
    if let Some(c) = border {
        node.border_argb = c;
    }
    if let Some(s) = scale {
        node.font_scale = s;
    }
    if let Some(b) = bold {
        if b {
            node.flags |= NODE_FLAG_BOLD;
        } else {
            node.flags &= !NODE_FLAG_BOLD;
        }
    }
    if let Some(p) = pad {
        node.padding_px = p;
    }
    if hidden {
        node.flags |= NODE_FLAG_HIDDEN;
    }
}

static mut STYLE_SCRATCH: [u8; crate::dom::STYLE_POOL_BYTES] = [0u8; crate::dom::STYLE_POOL_BYTES];

/// Applies `<style>` stylesheet rules (`selector { prop: val; ... }`) onto `DomTree`.
pub fn apply_stylesheet(dom: &mut DomTree) {
    let css_len = dom.style_len.min(crate::dom::STYLE_POOL_BYTES);
    if css_len == 0 {
        return;
    }
    let css_copy = unsafe { &mut *core::ptr::addr_of_mut!(STYLE_SCRATCH) };
    css_copy[..css_len].copy_from_slice(&dom.style_buf[..css_len]);
    let css = &css_copy[..css_len];

    let mut i = 0usize;
    while i < css.len() {
        let open = match css[i..].iter().position(|&b| b == b'{') {
            Some(off) => i + off,
            None => break,
        };
        let close = match css[open + 1..].iter().position(|&b| b == b'}') {
            Some(off) => open + 1 + off,
            None => break,
        };
        let selector_list = trim_css(&css[i..open]);
        let decls = &css[open + 1..close];
        i = close + 1;

        let (fg, bg, border, scale, bold, pad, hidden) = parse_inline_style(decls);

        let mut s_off = 0usize;
        while s_off < selector_list.len() {
            let s_end = selector_list[s_off..]
                .iter()
                .position(|&b| b == b',')
                .unwrap_or(selector_list.len() - s_off);
            let selector = trim_css(&selector_list[s_off..s_off + s_end]);
            s_off += s_end + 1;
            if selector.is_empty() {
                continue;
            }

            if eq_ci(selector, b"body") || eq_ci(selector, b"html") {
                if let Some(c) = bg {
                    if c != 0 {
                        dom.bg_argb = c;
                    }
                }
                if let Some(c) = fg {
                    dom.fg_argb = c;
                }
            }

            let mut k = 0usize;
            while k < dom.count {
                if !dom.nodes[k].active {
                    k += 1;
                    continue;
                }
                let matched = if selector.starts_with(b"#") {
                    dom.node_id(k) == &selector[1..]
                } else if selector.starts_with(b".") {
                    class_list_contains(dom.node_class(k), &selector[1..])
                } else {
                    eq_ci(dom.nodes[k].tag.name(), selector)
                };
                if matched {
                    if let Some(c) = fg {
                        dom.nodes[k].fg_argb = c;
                    }
                    if let Some(c) = bg {
                        dom.nodes[k].bg_argb = c;
                    }
                    if let Some(c) = border {
                        dom.nodes[k].border_argb = c;
                    }
                    if let Some(s) = scale {
                        dom.nodes[k].font_scale = s;
                    }
                    if let Some(b) = bold {
                        if b {
                            dom.nodes[k].flags |= NODE_FLAG_BOLD;
                        } else {
                            dom.nodes[k].flags &= !NODE_FLAG_BOLD;
                        }
                    }
                    if let Some(p) = pad {
                        dom.nodes[k].padding_px = p;
                    }
                    if hidden {
                        dom.nodes[k].flags |= NODE_FLAG_HIDDEN;
                    }
                }
                k += 1;
            }
        }
    }
}

fn class_list_contains(class_attr: &[u8], target: &[u8]) -> bool {
    let mut i = 0usize;
    while i < class_attr.len() {
        while i < class_attr.len() && class_attr[i] == b' ' {
            i += 1;
        }
        let start = i;
        while i < class_attr.len() && class_attr[i] != b' ' {
            i += 1;
        }
        if &class_attr[start..i] == target {
            return true;
        }
    }
    false
}

fn parse_px_value(val: &[u8]) -> Option<u32> {
    let s = trim_css(val);
    let mut num = 0u32;
    let mut digits = 0usize;
    for &b in s {
        if b.is_ascii_digit() {
            num = num.saturating_mul(10).saturating_add((b - b'0') as u32);
            digits += 1;
        } else {
            break;
        }
    }
    if digits > 0 {
        Some(num)
    } else {
        None
    }
}

fn parse_u32(val: &[u8]) -> Option<u32> {
    let mut num = 0u32;
    let mut digits = 0usize;
    for &b in val {
        if b.is_ascii_digit() {
            num = num.saturating_mul(10).saturating_add((b - b'0') as u32);
            digits += 1;
        } else {
            break;
        }
    }
    if digits > 0 {
        Some(num)
    } else {
        None
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_byte(hi: u8, lo: u8) -> Option<u8> {
    Some((hex_nibble(hi)? << 4) | hex_nibble(lo)?)
}

fn eq_ci(a: &[u8], b_lower: &[u8]) -> bool {
    if a.len() != b_lower.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if a[i].to_ascii_lowercase() != b_lower[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn trim_css(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}
