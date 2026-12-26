//! Pure `#![no_std]` Streaming Fixed-Arena HTML5 DOM Parser (`chrome.aep`)
//!
//! Strictly zero-heap: stores up to `MAX_DOM_NODES = 512` nodes in a flat array
//! backed by fixed `.bss` text (`64 KiB`) and attribute (`32 KiB`) pools so
//! paragraphs, URLs, form attributes, and inline styles never rely on `alloc`.

pub const MAX_DOM_NODES: usize = 512;
pub const TEXT_POOL_BYTES: usize = 65_536;
pub const ATTR_POOL_BYTES: usize = 32_768;
pub const STYLE_POOL_BYTES: usize = 4_096;
pub const SCRIPT_POOL_BYTES: usize = 2_048;

pub const NODE_FLAG_BOLD: u8 = 1 << 0;
pub const NODE_FLAG_ITALIC: u8 = 1 << 1;
pub const NODE_FLAG_HIDDEN: u8 = 1 << 2;
pub const NODE_FLAG_UNDERLINE: u8 = 1 << 3;
pub const NODE_FLAG_BLOCK: u8 = 1 << 4;
pub const NODE_FLAG_SUBMIT: u8 = 1 << 5;
pub const NODE_FLAG_PASSWORD: u8 = 1 << 6;

pub const INVALID_NODE_IDX: u16 = u16::MAX;

#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum TagKind {
    Unknown = 0,
    Html,
    Head,
    Title,
    Style,
    Script,
    Body,
    Div,
    Header,
    Nav,
    Section,
    Main,
    Article,
    Footer,
    H1,
    H2,
    H3,
    H4,
    H5,
    H6,
    P,
    A,
    Button,
    Input,
    Form,
    Span,
    Strong,
    Em,
    Ul,
    Ol,
    Li,
    Br,
    Hr,
    Pre,
    Code,
}

impl TagKind {
    pub fn from_bytes(raw: &[u8]) -> Self {
        if raw.is_empty() || raw.len() > 16 {
            return Self::Unknown;
        }
        let mut lower = [0u8; 16];
        let mut i = 0usize;
        while i < raw.len() {
            lower[i] = raw[i].to_ascii_lowercase();
            i += 1;
        }
        match &lower[..raw.len()] {
            b"html" => Self::Html,
            b"head" => Self::Head,
            b"title" => Self::Title,
            b"style" => Self::Style,
            b"script" => Self::Script,
            b"body" => Self::Body,
            b"div" => Self::Div,
            b"header" => Self::Header,
            b"nav" => Self::Nav,
            b"section" => Self::Section,
            b"main" => Self::Main,
            b"article" => Self::Article,
            b"footer" => Self::Footer,
            b"h1" => Self::H1,
            b"h2" => Self::H2,
            b"h3" => Self::H3,
            b"h4" => Self::H4,
            b"h5" => Self::H5,
            b"h6" => Self::H6,
            b"p" => Self::P,
            b"a" => Self::A,
            b"button" => Self::Button,
            b"input" => Self::Input,
            b"form" => Self::Form,
            b"span" => Self::Span,
            b"strong" | b"b" => Self::Strong,
            b"em" | b"i" => Self::Em,
            b"ul" => Self::Ul,
            b"ol" => Self::Ol,
            b"li" => Self::Li,
            b"br" => Self::Br,
            b"hr" => Self::Hr,
            b"pre" => Self::Pre,
            b"code" => Self::Code,
            _ => Self::Unknown,
        }
    }

    pub fn name(self) -> &'static [u8] {
        match self {
            Self::Body => b"body",
            Self::Div => b"div",
            Self::Header => b"header",
            Self::Nav => b"nav",
            Self::Section => b"section",
            Self::Main => b"main",
            Self::Article => b"article",
            Self::Footer => b"footer",
            Self::H1 => b"h1",
            Self::H2 => b"h2",
            Self::H3 => b"h3",
            Self::H4 => b"h4",
            Self::H5 => b"h5",
            Self::H6 => b"h6",
            Self::P => b"p",
            Self::A => b"a",
            Self::Button => b"button",
            Self::Input => b"input",
            Self::Form => b"form",
            Self::Span => b"span",
            Self::Strong => b"strong",
            Self::Em => b"em",
            Self::Ul => b"ul",
            Self::Ol => b"ol",
            Self::Li => b"li",
            Self::Br => b"br",
            Self::Hr => b"hr",
            Self::Pre => b"pre",
            Self::Code => b"code",
            _ => b"div",
        }
    }

    #[inline]
    pub const fn is_heading(self) -> bool {
        matches!(
            self,
            Self::H1 | Self::H2 | Self::H3 | Self::H4 | Self::H5 | Self::H6
        )
    }

    #[inline]
    pub const fn is_block(self) -> bool {
        matches!(
            self,
            Self::Body
                | Self::Div
                | Self::Header
                | Self::Nav
                | Self::Section
                | Self::Main
                | Self::Article
                | Self::Footer
                | Self::H1
                | Self::H2
                | Self::H3
                | Self::H4
                | Self::H5
                | Self::H6
                | Self::P
                | Self::Form
                | Self::Ul
                | Self::Ol
                | Self::Li
                | Self::Br
                | Self::Hr
                | Self::Pre
        )
    }

    #[inline]
    pub const fn is_void(self) -> bool {
        matches!(self, Self::Input | Self::Br | Self::Hr)
    }

    #[inline]
    pub const fn is_renderable_node(self) -> bool {
        matches!(
            self,
            Self::H1
                | Self::H2
                | Self::H3
                | Self::H4
                | Self::H5
                | Self::H6
                | Self::P
                | Self::A
                | Self::Button
                | Self::Input
                | Self::Form
                | Self::Span
                | Self::Strong
                | Self::Em
                | Self::Ul
                | Self::Ol
                | Self::Li
                | Self::Div
                | Self::Header
                | Self::Nav
                | Self::Section
                | Self::Main
                | Self::Article
                | Self::Footer
                | Self::Br
                | Self::Hr
                | Self::Pre
                | Self::Code
        )
    }
}

/// Compact 48-byte fixed-arena span descriptor.
#[derive(Copy, Clone)]
pub struct PoolSpan {
    pub off: u32,
    pub len: u16,
}

impl PoolSpan {
    pub const EMPTY: Self = Self { off: 0, len: 0 };

    #[inline]
    pub fn slice<'a>(&self, pool: &'a [u8]) -> &'a [u8] {
        let start = self.off as usize;
        let end = start.saturating_add(self.len as usize).min(pool.len());
        if start >= end {
            &[]
        } else {
            &pool[start..end]
        }
    }
}

/// Compact DOM node inside `[DomNode; 512]` (keeps total arena small for 1 MiB `.aep` limit).
#[derive(Copy, Clone)]
pub struct DomNode {
    pub active: bool,
    pub tag: TagKind,
    pub flags: u8,
    pub font_scale: u8,
    pub padding_px: u8,
    pub margin_px: u8,
    pub depth: u8,
    pub list_index: u8,
    pub parent: u16,
    pub form_idx: u16,
    pub fg_argb: u32,
    pub bg_argb: u32,
    pub border_argb: u32,
    pub text: PoolSpan,
    pub id: PoolSpan,
    pub class_name: PoolSpan,
    pub href: PoolSpan,
    pub name_attr: PoolSpan,
    pub placeholder: PoolSpan,
    pub value_attr: PoolSpan,
}

impl DomNode {
    pub const EMPTY: Self = Self {
        active: false,
        tag: TagKind::Unknown,
        flags: 0,
        font_scale: 1,
        padding_px: 2,
        margin_px: 4,
        depth: 0,
        list_index: 0,
        parent: INVALID_NODE_IDX,
        form_idx: INVALID_NODE_IDX,
        fg_argb: 0xFF0F_172A,
        bg_argb: 0x0000_0000,
        border_argb: 0x0000_0000,
        text: PoolSpan::EMPTY,
        id: PoolSpan::EMPTY,
        class_name: PoolSpan::EMPTY,
        href: PoolSpan::EMPTY,
        name_attr: PoolSpan::EMPTY,
        placeholder: PoolSpan::EMPTY,
        value_attr: PoolSpan::EMPTY,
    };

    #[inline]
    pub const fn is_hidden(&self) -> bool {
        (self.flags & NODE_FLAG_HIDDEN) != 0
    }

    #[inline]
    pub const fn is_bold(&self) -> bool {
        (self.flags & NODE_FLAG_BOLD) != 0
    }
}

pub struct DomTree {
    pub nodes: [DomNode; MAX_DOM_NODES],
    pub count: usize,
    pub text_pool: [u8; TEXT_POOL_BYTES],
    pub text_used: usize,
    pub attr_pool: [u8; ATTR_POOL_BYTES],
    pub attr_used: usize,
    pub style_buf: [u8; STYLE_POOL_BYTES],
    pub style_len: usize,
    pub script_buf: [u8; SCRIPT_POOL_BYTES],
    pub script_len: usize,
    pub title: [u8; 96],
    pub title_len: u8,
    pub bg_argb: u32,
    pub fg_argb: u32,
    pub truncated: bool,
}

impl DomTree {
    pub const EMPTY: Self = Self {
        nodes: [DomNode::EMPTY; MAX_DOM_NODES],
        count: 0,
        text_pool: [0; TEXT_POOL_BYTES],
        text_used: 0,
        attr_pool: [0; ATTR_POOL_BYTES],
        attr_used: 0,
        style_buf: [0; STYLE_POOL_BYTES],
        style_len: 0,
        script_buf: [0; SCRIPT_POOL_BYTES],
        script_len: 0,
        title: [0; 96],
        title_len: 0,
        bg_argb: 0xFFFF_FFFF,
        fg_argb: 0xFF0F_172A,
        truncated: false,
    };

    pub fn clear(&mut self) {
        self.count = 0;
        self.text_used = 0;
        self.attr_used = 0;
        self.style_len = 0;
        self.script_len = 0;
        self.title_len = 0;
        self.title = [0; 96];
        self.bg_argb = 0xFFFF_FFFF;
        self.fg_argb = 0xFF0F_172A;
        self.truncated = false;
    }

    pub fn title_bytes(&self) -> &[u8] {
        &self.title[..self.title_len as usize]
    }

    pub fn node_text(&self, idx: usize) -> &[u8] {
        if idx >= self.count {
            return &[];
        }
        self.nodes[idx].text.slice(&self.text_pool)
    }

    pub fn node_id(&self, idx: usize) -> &[u8] {
        if idx >= self.count {
            return &[];
        }
        self.nodes[idx].id.slice(&self.attr_pool)
    }

    pub fn node_class(&self, idx: usize) -> &[u8] {
        if idx >= self.count {
            return &[];
        }
        self.nodes[idx].class_name.slice(&self.attr_pool)
    }

    pub fn node_href(&self, idx: usize) -> &[u8] {
        if idx >= self.count {
            return &[];
        }
        self.nodes[idx].href.slice(&self.attr_pool)
    }

    pub fn node_name(&self, idx: usize) -> &[u8] {
        if idx >= self.count {
            return &[];
        }
        self.nodes[idx].name_attr.slice(&self.attr_pool)
    }

    pub fn node_placeholder(&self, idx: usize) -> &[u8] {
        if idx >= self.count {
            return &[];
        }
        self.nodes[idx].placeholder.slice(&self.attr_pool)
    }

    pub fn node_value(&self, idx: usize) -> &[u8] {
        if idx >= self.count {
            return &[];
        }
        self.nodes[idx].value_attr.slice(&self.attr_pool)
    }

    pub fn find_by_id(&self, id: &[u8]) -> Option<usize> {
        let mut i = 0usize;
        while i < self.count {
            if self.nodes[i].active && self.node_id(i) == id {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    pub fn alloc_attr(&mut self, bytes: &[u8]) -> PoolSpan {
        if bytes.is_empty() {
            return PoolSpan::EMPTY;
        }
        let avail = ATTR_POOL_BYTES.saturating_sub(self.attr_used);
        let take = bytes.len().min(avail).min(u16::MAX as usize);
        if take == 0 {
            return PoolSpan::EMPTY;
        }
        let off = self.attr_used;
        self.attr_pool[off..off + take].copy_from_slice(&bytes[..take]);
        self.attr_used += take;
        PoolSpan {
            off: off as u32,
            len: take as u16,
        }
    }

    pub fn alloc_text_decoded(&mut self, raw: &[u8], collapse_ws: bool) -> PoolSpan {
        let start = self.text_used;
        let mut cur = start;
        let mut i = 0usize;
        let mut prev_space = true;
        while i < raw.len() && cur < TEXT_POOL_BYTES && (cur - start) < u16::MAX as usize {
            let b = raw[i];
            if collapse_ws && (b == b' ' || b == b'\t' || b == b'\r' || b == b'\n') {
                if !prev_space {
                    self.text_pool[cur] = b' ';
                    cur += 1;
                    prev_space = true;
                }
                i += 1;
                continue;
            }
            if b == b'&' {
                if let Some((decoded, consumed)) = decode_html_entity(&raw[i..]) {
                    self.text_pool[cur] = decoded;
                    cur += 1;
                    prev_space = decoded == b' ';
                    i += consumed;
                    continue;
                }
            }
            self.text_pool[cur] = if b >= 0x20 && b < 0x7F || b == b'\n' {
                b
            } else if b == b'\t' {
                b' '
            } else {
                b' '
            };
            cur += 1;
            prev_space = false;
            i += 1;
        }
        if collapse_ws {
            while cur > start && self.text_pool[cur - 1] == b' ' {
                cur -= 1;
            }
        }
        let len = cur - start;
        self.text_used = cur;
        PoolSpan {
            off: start as u32,
            len: len as u16,
        }
    }

    pub fn append_text_decoded(&mut self, idx: usize, raw: &[u8], collapse_ws: bool) {
        if idx >= self.count || raw.is_empty() {
            return;
        }
        let existing = self.nodes[idx].text;
        // If existing span is right at the tail of text_pool, extend in-place.
        if (existing.off as usize + existing.len as usize) == self.text_used && existing.len > 0 {
            let mut cur = self.text_used;
            if collapse_ws && cur < TEXT_POOL_BYTES && self.text_pool[cur - 1] != b' ' {
                let first = raw[0];
                if first != b' ' && first != b'\t' && first != b'\r' && first != b'\n' {
                    self.text_pool[cur] = b' ';
                    cur += 1;
                }
            }
            let added_start = cur;
            let mut i = 0usize;
            let mut prev_space = cur > 0 && self.text_pool[cur - 1] == b' ';
            while i < raw.len()
                && cur < TEXT_POOL_BYTES
                && (cur - existing.off as usize) < u16::MAX as usize
            {
                let b = raw[i];
                if collapse_ws && (b == b' ' || b == b'\t' || b == b'\r' || b == b'\n') {
                    if !prev_space {
                        self.text_pool[cur] = b' ';
                        cur += 1;
                        prev_space = true;
                    }
                    i += 1;
                    continue;
                }
                if b == b'&' {
                    if let Some((decoded, consumed)) = decode_html_entity(&raw[i..]) {
                        self.text_pool[cur] = decoded;
                        cur += 1;
                        prev_space = decoded == b' ';
                        i += consumed;
                        continue;
                    }
                }
                self.text_pool[cur] = if (b >= 0x20 && b < 0x7F) || b == b'\n' {
                    b
                } else {
                    b' '
                };
                cur += 1;
                prev_space = false;
                i += 1;
            }
            if collapse_ws {
                while cur > added_start && self.text_pool[cur - 1] == b' ' {
                    cur -= 1;
                }
            }
            self.nodes[idx].text.len = (cur - existing.off as usize) as u16;
            self.text_used = cur;
        } else {
            let span = self.alloc_text_decoded(raw, collapse_ws);
            if span.len > 0 {
                self.nodes[idx].text = span;
            }
        }
    }

    pub fn set_node_text(&mut self, idx: usize, s: &[u8]) {
        if idx >= self.count {
            return;
        }
        let span = self.alloc_text_decoded(s, false);
        self.nodes[idx].text = span;
    }

    /// Streaming HTML5 parser populating `nodes[..512]` and applying inline CSS styles.
    pub fn parse_html(&mut self, html: &[u8]) {
        self.clear();
        let mut i = 0usize;
        let mut stack: [u16; 32] = [INVALID_NODE_IDX; 32];
        let mut stack_len = 0usize;
        let mut list_counters: [u8; 32] = [0; 32];
        let mut list_ordered: [bool; 32] = [false; 32];
        let mut active_form: u16 = INVALID_NODE_IDX;
        let mut in_title = false;
        let mut in_style = false;
        let mut in_script = false;
        let mut in_pre = false;

        while i < html.len() {
            if in_style {
                if let Some(end_off) = find_closing_tag_ci(&html[i..], b"</style") {
                    let take = end_off.min(STYLE_POOL_BYTES.saturating_sub(self.style_len));
                    if take > 0 {
                        self.style_buf[self.style_len..self.style_len + take]
                            .copy_from_slice(&html[i..i + take]);
                        self.style_len += take;
                    }
                    i += end_off;
                    if let Some(gt) = html[i..].iter().position(|&b| b == b'>') {
                        i += gt + 1;
                    } else {
                        break;
                    }
                    in_style = false;
                    continue;
                } else {
                    let take = (html.len() - i).min(STYLE_POOL_BYTES.saturating_sub(self.style_len));
                    self.style_buf[self.style_len..self.style_len + take]
                        .copy_from_slice(&html[i..i + take]);
                    self.style_len += take;
                    break;
                }
            }
            if in_script {
                if let Some(end_off) = find_closing_tag_ci(&html[i..], b"</script") {
                    let take = end_off.min(SCRIPT_POOL_BYTES.saturating_sub(self.script_len));
                    if take > 0 {
                        self.script_buf[self.script_len..self.script_len + take]
                            .copy_from_slice(&html[i..i + take]);
                        self.script_len += take;
                    }
                    i += end_off;
                    if let Some(gt) = html[i..].iter().position(|&b| b == b'>') {
                        i += gt + 1;
                    } else {
                        break;
                    }
                    in_script = false;
                    continue;
                } else {
                    let take = (html.len() - i).min(SCRIPT_POOL_BYTES.saturating_sub(self.script_len));
                    self.script_buf[self.script_len..self.script_len + take]
                        .copy_from_slice(&html[i..i + take]);
                    self.script_len += take;
                    break;
                }
            }

            if html[i] == b'<' {
                // Skip HTML comments `<!-- ... -->`.
                if html[i..].starts_with(b"<!--") {
                    if let Some(end_rel) = find_bytes(&html[i + 4..], b"-->") {
                        i += 4 + end_rel + 3;
                        continue;
                    } else {
                        break;
                    }
                }
                let close = match html[i + 1..].iter().position(|&b| b == b'>') {
                    Some(off) => i + 1 + off,
                    None => break,
                };
                let inner = trim(&html[i + 1..close]);
                i = close + 1;
                if inner.is_empty() || inner[0] == b'!' || inner[0] == b'?' {
                    continue;
                }
                if inner[0] == b'/' {
                    let tname = trim(&inner[1..]);
                    let tk = TagKind::from_bytes(tname);
                    if tk == TagKind::Title {
                        in_title = false;
                        continue;
                    }
                    if tk == TagKind::Pre {
                        in_pre = false;
                    }
                    if tk == TagKind::Form {
                        active_form = INVALID_NODE_IDX;
                    }
                    // Pop stack back to matching tag if present.
                    let mut p = stack_len;
                    while p > 0 {
                        p -= 1;
                        let nidx = stack[p] as usize;
                        if nidx < self.count && self.nodes[nidx].tag == tk {
                            stack_len = p;
                            break;
                        }
                    }
                    continue;
                }

                let mut name_end = 0usize;
                while name_end < inner.len()
                    && inner[name_end] != b' '
                    && inner[name_end] != b'\t'
                    && inner[name_end] != b'\r'
                    && inner[name_end] != b'\n'
                    && inner[name_end] != b'/'
                {
                    name_end += 1;
                }
                let self_closing = inner.ends_with(b"/");
                let tk = TagKind::from_bytes(&inner[..name_end]);
                let attrs = &inner[name_end..];

                if tk == TagKind::Title {
                    in_title = true;
                    continue;
                }
                if tk == TagKind::Style {
                    in_style = true;
                    continue;
                }
                if tk == TagKind::Script {
                    in_script = true;
                    continue;
                }
                if tk == TagKind::Body {
                    let mut style_tmp = [0u8; 256];
                    let sl = parse_attr_into(attrs, b"style", &mut style_tmp);
                    if sl > 0 {
                        let (fg, bg, _, _, _, _, _) = crate::css::parse_inline_style(&style_tmp[..sl]);
                        if let Some(c) = fg {
                            self.fg_argb = c;
                        }
                        if let Some(c) = bg {
                            self.bg_argb = c;
                        }
                    }
                    continue;
                }
                if !tk.is_renderable_node() {
                    continue;
                }
                if self.count >= MAX_DOM_NODES {
                    self.truncated = true;
                    continue;
                }

                let idx = self.count;
                let mut node = DomNode::EMPTY;
                node.active = true;
                node.tag = tk;
                node.depth = stack_len.min(31) as u8;
                node.parent = if stack_len > 0 {
                    stack[stack_len - 1]
                } else {
                    INVALID_NODE_IDX
                };
                node.form_idx = active_form;
                node.fg_argb = self.fg_argb;
                if tk.is_block() {
                    node.flags |= NODE_FLAG_BLOCK;
                }
                match tk {
                    TagKind::H1 => {
                        node.font_scale = 2;
                        node.fg_argb = 0xFF1A_73E8;
                        node.flags |= NODE_FLAG_BOLD;
                        node.margin_px = 10;
                    }
                    TagKind::H2 => {
                        node.font_scale = 2;
                        node.fg_argb = 0xFF1E_293B;
                        node.flags |= NODE_FLAG_BOLD;
                        node.margin_px = 8;
                    }
                    TagKind::H3 | TagKind::H4 | TagKind::H5 | TagKind::H6 => {
                        node.font_scale = 1;
                        node.fg_argb = 0xFF33_4155;
                        node.flags |= NODE_FLAG_BOLD;
                        node.margin_px = 6;
                    }
                    TagKind::A => {
                        node.fg_argb = 0xFF1D_4ED8;
                        node.flags |= NODE_FLAG_UNDERLINE;
                    }
                    TagKind::Button => {
                        node.fg_argb = 0xFFFF_FFFF;
                        node.bg_argb = 0xFF1A_73E8;
                        node.padding_px = 6;
                        node.flags |= NODE_FLAG_BOLD;
                    }
                    TagKind::Input => {
                        node.fg_argb = 0xFF0F_172A;
                        node.bg_argb = 0xFFF8_FAFC;
                        node.border_argb = 0xFF94_A3B8;
                        node.padding_px = 5;
                    }
                    TagKind::Strong => {
                        node.flags |= NODE_FLAG_BOLD;
                    }
                    TagKind::Em => {
                        node.flags |= NODE_FLAG_ITALIC;
                    }
                    TagKind::Pre | TagKind::Code => {
                        node.bg_argb = 0xFFF1_F5F9;
                        node.fg_argb = 0xFF0F_172A;
                        node.padding_px = 4;
                    }
                    TagKind::Li => {
                        if stack_len > 0 && list_ordered[stack_len - 1] {
                            list_counters[stack_len - 1] =
                                list_counters[stack_len - 1].saturating_add(1);
                            node.list_index = list_counters[stack_len - 1];
                        }
                    }
                    TagKind::Hr => {
                        node.border_argb = 0xFFCB_D5E1;
                    }
                    _ => {}
                }

                let mut tmp = [0u8; 256];
                let n = parse_attr_into(attrs, b"id", &mut tmp);
                if n > 0 {
                    node.id = self.alloc_attr(&tmp[..n]);
                }
                let n = parse_attr_into(attrs, b"class", &mut tmp);
                if n > 0 {
                    node.class_name = self.alloc_attr(&tmp[..n]);
                }
                let n = parse_attr_into(attrs, b"href", &mut tmp);
                if n > 0 {
                    node.href = self.alloc_attr(&tmp[..n]);
                }
                if tk == TagKind::Form {
                    let n = parse_attr_into(attrs, b"action", &mut tmp);
                    if n > 0 {
                        node.href = self.alloc_attr(&tmp[..n]);
                    }
                    let n = parse_attr_into(attrs, b"method", &mut tmp);
                    if n > 0 {
                        node.name_attr = self.alloc_attr(&tmp[..n]);
                    }
                }
                if tk == TagKind::Input || tk == TagKind::Button {
                    let n = parse_attr_into(attrs, b"name", &mut tmp);
                    if n > 0 {
                        node.name_attr = self.alloc_attr(&tmp[..n]);
                    }
                    let n = parse_attr_into(attrs, b"placeholder", &mut tmp);
                    if n > 0 {
                        node.placeholder = self.alloc_attr(&tmp[..n]);
                    }
                    let n = parse_attr_into(attrs, b"value", &mut tmp);
                    if n > 0 {
                        node.value_attr = self.alloc_attr(&tmp[..n]);
                        node.text = self.alloc_text_decoded(&tmp[..n], false);
                    }
                    let n = parse_attr_into(attrs, b"type", &mut tmp);
                    if n > 0 {
                        if eq_ci(&tmp[..n], b"submit") {
                            node.flags |= NODE_FLAG_SUBMIT;
                            node.bg_argb = 0xFF1A_73E8;
                            node.fg_argb = 0xFFFF_FFFF;
                            if node.text.len == 0 {
                                node.text = self.alloc_text_decoded(b"Submit", false);
                            }
                        } else if eq_ci(&tmp[..n], b"hidden") {
                            node.flags |= NODE_FLAG_HIDDEN;
                        } else if eq_ci(&tmp[..n], b"password") {
                            node.flags |= NODE_FLAG_PASSWORD;
                        }
                    } else if tk == TagKind::Button {
                        node.flags |= NODE_FLAG_SUBMIT;
                    }
                }

                // Inline style="..." attribute has higher specificity than defaults.
                let sl = parse_attr_into(attrs, b"style", &mut tmp);
                if sl > 0 {
                    crate::css::apply_inline_style_to_node(&mut node, &tmp[..sl]);
                }

                self.nodes[idx] = node;
                self.count += 1;

                if tk == TagKind::Form {
                    active_form = idx as u16;
                }
                if tk == TagKind::Pre {
                    in_pre = true;
                }
                if !tk.is_void() && !self_closing && stack_len < stack.len() {
                    stack[stack_len] = idx as u16;
                    list_ordered[stack_len] = tk == TagKind::Ol;
                    list_counters[stack_len] = 0;
                    stack_len += 1;
                }
            } else {
                let next_lt = html[i..]
                    .iter()
                    .position(|&b| b == b'<')
                    .unwrap_or(html.len() - i);
                let chunk = &html[i..i + next_lt];
                i += next_lt;
                if in_title {
                    let t = trim(chunk);
                    let mut dec = [0u8; 96];
                    let dl = decode_into(t, &mut dec, true);
                    if dl > 0 {
                        let copy = dl.min(96);
                        self.title[..copy].copy_from_slice(&dec[..copy]);
                        self.title_len = copy as u8;
                    }
                } else {
                    let trimmed = if in_pre { chunk } else { trim(chunk) };
                    if trimmed.is_empty() {
                        continue;
                    }
                    if stack_len > 0 {
                        let parent_idx = stack[stack_len - 1] as usize;
                        self.append_text_decoded(parent_idx, trimmed, !in_pre);
                    } else if self.count < MAX_DOM_NODES {
                        let idx = self.count;
                        let mut node = DomNode::EMPTY;
                        node.active = true;
                        node.tag = TagKind::P;
                        node.fg_argb = self.fg_argb;
                        node.flags |= NODE_FLAG_BLOCK;
                        node.text = self.alloc_text_decoded(trimmed, true);
                        self.nodes[idx] = node;
                        self.count += 1;
                    }
                }
            }
        }
    }
}

pub fn decode_html_entity(s: &[u8]) -> Option<(u8, usize)> {
    if s.len() < 3 || s[0] != b'&' {
        return None;
    }
    let semi = s[..s.len().min(10)].iter().position(|&b| b == b';')?;
    let ent = &s[1..semi];
    let ch = match ent {
        b"amp" => b'&',
        b"lt" => b'<',
        b"gt" => b'>',
        b"quot" => b'"',
        b"apos" | b"#39" | b"#x27" | b"#X27" => b'\'',
        b"nbsp" => b' ',
        b"copy" => b'c',
        b"mdash" | b"ndash" => b'-',
        b"hellip" => b'.',
        _ if ent.starts_with(b"#x") || ent.starts_with(b"#X") => {
            let mut val = 0u32;
            for &b in &ent[2..] {
                let d = match b {
                    b'0'..=b'9' => (b - b'0') as u32,
                    b'a'..=b'f' => (b - b'a' + 10) as u32,
                    b'A'..=b'F' => (b - b'A' + 10) as u32,
                    _ => return None,
                };
                val = val.saturating_mul(16).saturating_add(d);
            }
            if (0x20..0x7F).contains(&val) {
                val as u8
            } else {
                b' '
            }
        }
        _ if ent.starts_with(b"#") => {
            let mut val = 0u32;
            for &b in &ent[1..] {
                if !b.is_ascii_digit() {
                    return None;
                }
                val = val.saturating_mul(10).saturating_add((b - b'0') as u32);
            }
            if (0x20..0x7F).contains(&val) {
                val as u8
            } else {
                b' '
            }
        }
        _ => return None,
    };
    Some((ch, semi + 1))
}

pub fn decode_into(raw: &[u8], out: &mut [u8], collapse_ws: bool) -> usize {
    let mut i = 0usize;
    let mut o = 0usize;
    let mut prev_space = true;
    while i < raw.len() && o < out.len() {
        let b = raw[i];
        if collapse_ws && (b == b' ' || b == b'\t' || b == b'\r' || b == b'\n') {
            if !prev_space {
                out[o] = b' ';
                o += 1;
                prev_space = true;
            }
            i += 1;
            continue;
        }
        if b == b'&' {
            if let Some((ch, used)) = decode_html_entity(&raw[i..]) {
                out[o] = ch;
                o += 1;
                prev_space = ch == b' ';
                i += used;
                continue;
            }
        }
        out[o] = if b >= 0x20 && b < 0x7F { b } else { b' ' };
        o += 1;
        prev_space = false;
        i += 1;
    }
    if collapse_ws {
        while o > 0 && out[o - 1] == b' ' {
            o -= 1;
        }
    }
    o
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    let mut i = 0usize;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_closing_tag_ci(hay: &[u8], needle_lower: &[u8]) -> Option<usize> {
    if needle_lower.is_empty() || hay.len() < needle_lower.len() {
        return None;
    }
    let mut i = 0usize;
    while i + needle_lower.len() <= hay.len() {
        let mut matched = true;
        let mut k = 0usize;
        while k < needle_lower.len() {
            if hay[i + k].to_ascii_lowercase() != needle_lower[k] {
                matched = false;
                break;
            }
            k += 1;
        }
        if matched {
            return Some(i);
        }
        i += 1;
    }
    None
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

fn trim(mut s: &[u8]) -> &[u8] {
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

fn parse_attr_into(attrs: &[u8], key: &[u8], out: &mut [u8]) -> usize {
    let mut i = 0usize;
    while i + key.len() < attrs.len() {
        let prev_ok = i == 0
            || attrs[i - 1] == b' '
            || attrs[i - 1] == b'\t'
            || attrs[i - 1] == b'\r'
            || attrs[i - 1] == b'\n';
        if prev_ok && eq_ci(&attrs[i..i + key.len()], key) {
            let mut j = i + key.len();
            while j < attrs.len() && (attrs[j] == b' ' || attrs[j] == b'\t') {
                j += 1;
            }
            if j < attrs.len() && attrs[j] == b'=' {
                j += 1;
                while j < attrs.len() && (attrs[j] == b' ' || attrs[j] == b'\t') {
                    j += 1;
                }
                if j >= attrs.len() {
                    return 0;
                }
                let val = if attrs[j] == b'\'' || attrs[j] == b'"' {
                    let quote = attrs[j];
                    j += 1;
                    let start = j;
                    while j < attrs.len() && attrs[j] != quote {
                        j += 1;
                    }
                    &attrs[start..j]
                } else {
                    let start = j;
                    while j < attrs.len()
                        && attrs[j] != b' '
                        && attrs[j] != b'\t'
                        && attrs[j] != b'\r'
                        && attrs[j] != b'\n'
                        && attrs[j] != b'/'
                    {
                        j += 1;
                    }
                    &attrs[start..j]
                };
                let n = decode_into(val, out, false);
                return n;
            }
        }
        i += 1;
    }
    0
}
