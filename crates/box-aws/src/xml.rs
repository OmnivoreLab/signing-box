//! A small strict XML reader for AWS's Query/REST-XML replies (S3, IAM, STS). It builds a tree of
//! elements and text. Refused: DOCTYPE, comments, CDATA, processing instructions other than the
//! leading `<?xml …?>`, entities other than the five predefined ones and numeric references,
//! mismatched or unclosed tags, text outside the root, depth > [`MAX_DEPTH`], more than
//! [`MAX_NODES`] elements. Attributes are parsed for well-formedness and kept (namespaces are not
//! interpreted; AWS puts `xmlns` only on the root).

pub const MAX_DEPTH: usize = 16;
pub const MAX_NODES: usize = 20_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    Element(Element),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Node>,
}

impl Element {
    /// Child elements in document order.
    pub fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|n| match n {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        })
    }

    /// The only child element named `name`; `Err` if there are several.
    pub fn child(&self, name: &str) -> Result<Option<&Element>, XmlError> {
        let mut it = self.elements().filter(|e| e.name == name);
        let first = it.next();
        if it.next().is_some() {
            return Err(XmlError(format!("repeated <{name}>")));
        }
        Ok(first)
    }

    /// Concatenated text content; `Err` if the element has child elements.
    pub fn text(&self) -> Result<String, XmlError> {
        let mut s = String::new();
        for n in &self.children {
            match n {
                Node::Text(t) => s.push_str(t),
                Node::Element(e) => {
                    return Err(XmlError(format!("<{}> inside a text element", e.name)))
                }
            }
        }
        Ok(s)
    }

    /// Text of the only child `name`, if present.
    pub fn child_text(&self, name: &str) -> Result<Option<String>, XmlError> {
        self.child(name)?.map(Element::text).transpose()
    }

    /// Text of the only child `name`, which must be present.
    pub fn required(&self, name: &str) -> Result<String, XmlError> {
        self.child_text(name)?
            .ok_or_else(|| XmlError(format!("<{name}> missing in <{}>", self.name)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlError(pub String);

impl std::fmt::Display for XmlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "xml: {}", self.0)
    }
}

impl std::error::Error for XmlError {}

fn err<T>(m: &str) -> Result<T, XmlError> {
    Err(XmlError(m.to_string()))
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':')
}

fn unescape(raw: &str) -> Result<String, XmlError> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let end = rest[i..]
            .find(';')
            .ok_or_else(|| XmlError("unterminated entity".into()))?
            + i;
        let ent = &rest[i + 1..end];
        let c = match ent {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let n = if let Some(h) = ent.strip_prefix("#x") {
                    u32::from_str_radix(h, 16).ok()
                } else if let Some(d) = ent.strip_prefix('#') {
                    d.parse::<u32>().ok()
                } else {
                    None
                };
                n.and_then(char::from_u32)
                    // XML 1.0 Char: no C0 controls other than tab, LF and CR.
                    .filter(|c| !c.is_ascii_control() || matches!(c, '\t' | '\n' | '\r'))
                    .ok_or_else(|| XmlError(format!("entity &{ent}; not allowed")))?
            }
        };
        out.push(c);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

struct Parser<'a> {
    s: &'a str,
    pos: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        &self.s[self.pos..]
    }

    fn skip_ws(&mut self) {
        let t = self.rest();
        self.pos += t.len() - t.trim_start_matches([' ', '\t', '\r', '\n']).len();
    }

    fn name(&mut self) -> Result<&'a str, XmlError> {
        let t = self.rest();
        let n = t.bytes().take_while(|b| is_name_byte(*b)).count();
        if n == 0 {
            return err("expected a name");
        }
        self.pos += n;
        Ok(&t[..n])
    }

    fn element(&mut self, depth: usize) -> Result<Element, XmlError> {
        if depth > MAX_DEPTH {
            return err("too deep");
        }
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return err("too many elements");
        }
        if !self.rest().starts_with('<') {
            return err("expected '<'");
        }
        self.pos += 1;
        let name = self.name()?.to_string();
        let mut attrs = Vec::new();
        loop {
            let before = self.pos;
            self.skip_ws();
            let t = self.rest();
            if t.starts_with("/>") {
                self.pos += 2;
                return Ok(Element {
                    name,
                    attrs,
                    children: vec![],
                });
            }
            if t.starts_with('>') {
                self.pos += 1;
                break;
            }
            if self.pos == before {
                return err("expected whitespace before an attribute");
            }
            let an = self.name()?.to_string();
            if !self.rest().starts_with('=') {
                return err("expected '='");
            }
            self.pos += 1;
            let q = self.rest().chars().next();
            if !matches!(q, Some('"') | Some('\'')) {
                return err("expected a quoted attribute value");
            }
            let q = q.unwrap();
            self.pos += 1;
            let end = self
                .rest()
                .find(q)
                .ok_or_else(|| XmlError("unterminated attribute".into()))?;
            let raw = &self.rest()[..end];
            if raw.contains('<') {
                return err("'<' in attribute value");
            }
            if attrs.iter().any(|(k, _)| *k == an) {
                return err("duplicate attribute");
            }
            attrs.push((an, unescape(raw)?));
            self.pos += end + 1;
        }
        let mut children = Vec::new();
        loop {
            let t = self.rest();
            if t.is_empty() {
                return Err(XmlError(format!("<{name}> not closed")));
            }
            if let Some(r) = t.strip_prefix("</") {
                let n = r.bytes().take_while(|b| is_name_byte(*b)).count();
                if &r[..n] != name.as_str() {
                    return Err(XmlError(format!("</{}> closes <{name}>", &r[..n])));
                }
                self.pos += 2 + n;
                self.skip_ws();
                if !self.rest().starts_with('>') {
                    return err("expected '>'");
                }
                self.pos += 1;
                return Ok(Element {
                    name,
                    attrs,
                    children,
                });
            }
            if t.starts_with("<!") || t.starts_with("<?") {
                return err("comments, CDATA, DOCTYPE and processing instructions are not allowed");
            }
            if t.starts_with('<') {
                children.push(Node::Element(self.element(depth + 1)?));
                continue;
            }
            let end = t.find('<').unwrap_or(t.len());
            let raw = &t[..end];
            if raw.contains("]]>") {
                return err("']]>' in text");
            }
            children.push(Node::Text(unescape(raw)?));
            self.pos += end;
        }
    }
}

/// Parse a whole document and return its root element.
pub fn parse(doc: &[u8]) -> Result<Element, XmlError> {
    let s = std::str::from_utf8(doc).map_err(|_| XmlError("not UTF-8".into()))?;
    let s = s.strip_prefix('\u{feff}').unwrap_or(s);
    let mut p = Parser {
        s,
        pos: 0,
        nodes: 0,
    };
    // Only the XML declaration itself (`<?xml` then whitespace), not e.g. `<?xml-stylesheet`.
    if p.rest().starts_with("<?xml ") || p.rest().starts_with("<?xml\t") {
        let end = p
            .rest()
            .find("?>")
            .ok_or_else(|| XmlError("unterminated XML declaration".into()))?;
        p.pos += end + 2;
    }
    p.skip_ws();
    let root = p.element(0)?;
    p.skip_ws();
    if !p.rest().is_empty() {
        return err("content after the root element");
    }
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_aws_shapes() {
        let doc = br#"<?xml version="1.0" encoding="UTF-8"?>
<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>b</Name><Prefix>p/</Prefix>
  <Version><Key>p/a&amp;b</Key><VersionId>v1</VersionId></Version>
  <DeleteMarker><Key>p/a</Key><VersionId>v2</VersionId></DeleteMarker>
  <Empty/>
</ListVersionsResult>"#;
        let r = parse(doc).unwrap();
        assert_eq!(r.name, "ListVersionsResult");
        assert_eq!(
            r.attrs,
            [(
                "xmlns".to_string(),
                "http://s3.amazonaws.com/doc/2006-03-01/".to_string()
            )]
        );
        let names: Vec<_> = r.elements().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            ["Name", "Prefix", "Version", "DeleteMarker", "Empty"]
        );
        let v = r.child("Version").unwrap().unwrap();
        assert_eq!(v.required("Key").unwrap(), "p/a&b");
        assert_eq!(r.child_text("Empty").unwrap().as_deref(), Some(""));
        assert_eq!(r.child_text("Missing").unwrap(), None);
        assert!(r.required("Missing").is_err());
        assert_eq!(
            parse(b"<a>&#x41;&#66;&lt;</a>").unwrap().text().unwrap(),
            "AB<"
        );
    }

    #[test]
    fn refusals() {
        for bad in [
            &b"<!DOCTYPE a [<!ENTITY x 'y'>]><a>&x;</a>"[..],
            b"<a><!-- c --></a>",
            b"<a><![CDATA[x]]></a>",
            b"<a>&x;</a>",
            b"<a>&#0;</a>",
            b"<a><b></a></b>",
            b"<a>",
            b"<a></a><b></b>",
            b"<a></a>x",
            b"<a x='1' x='2'></a>",
            b"<a x='1'y='2'></a>",
            b"<a><?pi x?></a>",
            b"\xff",
            b"",
        ] {
            assert!(parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        let deep = "<a>".repeat(MAX_DEPTH + 2) + &"</a>".repeat(MAX_DEPTH + 2);
        assert!(parse(deep.as_bytes()).is_err());
        let ok = "<a>".repeat(MAX_DEPTH + 1) + &"</a>".repeat(MAX_DEPTH + 1);
        assert!(parse(ok.as_bytes()).is_ok());
        let r = parse(b"<r><k>1</k><k>2</k><t><x/></t></r>").unwrap();
        assert!(r.child("k").is_err(), "repeated child refused");
        assert!(r.child_text("t").is_err(), "element inside text refused");
    }
}

#[cfg(test)]
mod audit {
    use super::*;

    #[test]
    fn gap_more_refusals() {
        for bad in [
            &b"<a>x]]>y</a>"[..],
            b"<a x='<'></a>",
            b"<a x='1></a>",
            b"<a x=1></a>",
            b"<?xml version='1.0'<a/>",
            b"<a>&#xD800;</a>",
            b"<a>&#x110000;</a>",
            b"<a>&#xFFFFFFFFF;</a>",
            b"<a>&#x;</a>",
            b"<a>&amp</a>",
            b"<a></ab>",
            b"<a></a ",
            b"x<a/>",
            b"<!-- c --><a/>",
        ] {
            assert!(parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        assert!(parse(b"\xef\xbb\xbf<a/>").is_ok(), "BOM");
        assert!(parse(b"<a/>\n  ").is_ok(), "trailing whitespace");
    }

    #[test]
    fn gap_node_cap() {
        let ok = format!("<r>{}</r>", "<e/>".repeat(MAX_NODES - 1));
        assert!(parse(ok.as_bytes()).is_ok());
        let too_many = format!("<r>{}</r>", "<e/>".repeat(MAX_NODES));
        assert_eq!(
            parse(too_many.as_bytes()),
            Err(XmlError("too many elements".into()))
        );
    }

    // PROBE: anything starting with "<?xml" is taken as the XML declaration (e.g. a stylesheet PI).
    #[test]
    fn want_only_real_xml_declaration_skipped() {
        assert!(parse(b"<?xml-stylesheet href='x'?><a/>").is_err());
    }

    // PROBE: character references to C0 controls (not legal XML 1.0 chars) are accepted.
    #[test]
    fn want_c0_char_refs_refused() {
        assert!(parse(b"<a>&#1;</a>").is_err());
        assert!(parse(b"<a>&#x1B;</a>").is_err());
    }
}
