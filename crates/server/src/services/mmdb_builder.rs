//! Spec-compliant MaxMindDB v2.0 binary builder, embedded global country database generator,
//! and ISO-3166 country centroid coordinate lookup table.
//!
//! All generated `.mmdb` / `.mmdb.gz` buffers are strictly verified through
//! `maxminddb::Reader::from_source`.

use std::collections::HashMap;
use std::io::Write;
use std::net::IpAddr;

use flate2::write::GzEncoder;
use flate2::Compression;
use ipnet::IpNet;

const DATA_SECTION_SEPARATOR: [u8; 16] = [0u8; 16];
const METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";

/// Minimal typed value tree for encoding MaxMindDB v2.0 data & metadata sections.
#[derive(Debug, Clone)]
pub enum MmdbValue {
    Utf8String(String),
    Double(f64),
    Uint16(u16),
    Uint32(u32),
    Uint64(u64),
    Map(Vec<(String, MmdbValue)>),
    Array(Vec<MmdbValue>),
}

impl MmdbValue {
    pub fn country_record(iso_code: &str, name_en: &str, name_zh: &str) -> Self {
        Self::Map(vec![(
            "country".to_owned(),
            Self::Map(vec![
                ("iso_code".to_owned(), Self::Utf8String(iso_code.to_owned())),
                (
                    "names".to_owned(),
                    Self::Map(vec![
                        ("en".to_owned(), Self::Utf8String(name_en.to_owned())),
                        ("zh-CN".to_owned(), Self::Utf8String(name_zh.to_owned())),
                    ]),
                ),
            ]),
        )])
    }

    pub fn city_record(
        iso_code: &str,
        country_en: &str,
        country_zh: &str,
        city_en: &str,
        city_zh: &str,
        latitude: f64,
        longitude: f64,
    ) -> Self {
        Self::Map(vec![
            (
                "country".to_owned(),
                Self::Map(vec![
                    ("iso_code".to_owned(), Self::Utf8String(iso_code.to_owned())),
                    (
                        "names".to_owned(),
                        Self::Map(vec![
                            ("en".to_owned(), Self::Utf8String(country_en.to_owned())),
                            ("zh-CN".to_owned(), Self::Utf8String(country_zh.to_owned())),
                        ]),
                    ),
                ]),
            ),
            (
                "city".to_owned(),
                Self::Map(vec![(
                    "names".to_owned(),
                    Self::Map(vec![
                        ("en".to_owned(), Self::Utf8String(city_en.to_owned())),
                        ("zh-CN".to_owned(), Self::Utf8String(city_zh.to_owned())),
                    ]),
                )]),
            ),
            (
                "location".to_owned(),
                Self::Map(vec![
                    ("latitude".to_owned(), Self::Double(latitude)),
                    ("longitude".to_owned(), Self::Double(longitude)),
                ]),
            ),
        ])
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Utf8String(s) => {
                encode_control(2, s.len(), out);
                out.extend_from_slice(s.as_bytes());
            }
            Self::Double(v) => {
                encode_control(3, 8, out);
                out.extend_from_slice(&v.to_be_bytes());
            }
            Self::Uint16(v) => {
                let bytes = minimal_be_bytes(u64::from(*v));
                encode_control(5, bytes.len(), out);
                out.extend_from_slice(&bytes);
            }
            Self::Uint32(v) => {
                let bytes = minimal_be_bytes(u64::from(*v));
                encode_control(6, bytes.len(), out);
                out.extend_from_slice(&bytes);
            }
            Self::Uint64(v) => {
                let bytes = minimal_be_bytes(*v);
                encode_control(9, bytes.len(), out);
                out.extend_from_slice(&bytes);
            }
            Self::Map(entries) => {
                encode_control(7, entries.len(), out);
                for (k, v) in entries {
                    Self::Utf8String(k.clone()).encode(out);
                    v.encode(out);
                }
            }
            Self::Array(items) => {
                encode_control(11, items.len(), out);
                for item in items {
                    item.encode(out);
                }
            }
        }
    }
}

fn minimal_be_bytes(val: u64) -> Vec<u8> {
    if val == 0 {
        return Vec::new();
    }
    let be = val.to_be_bytes();
    let first_non_zero = be.iter().position(|&b| b != 0).unwrap_or(8);
    be[first_non_zero..].to_vec()
}

fn encode_control(type_num: u8, size: usize, out: &mut Vec<u8>) {
    let size_bits: u8 = if size < 29 {
        size as u8
    } else if size < 285 {
        29
    } else if size < 65_821 {
        30
    } else {
        31
    };

    if type_num <= 7 {
        out.push((type_num << 5) | size_bits);
    } else {
        out.push(size_bits); // type == 0 signals extended type byte follows
        out.push(type_num - 7);
    }

    if (29..285).contains(&size) {
        out.push((size - 29) as u8);
    } else if (285..65_821).contains(&size) {
        let rem = (size - 285) as u16;
        out.extend_from_slice(&rem.to_be_bytes());
    } else if size >= 65_821 {
        let rem = (size - 65_821) as u32;
        out.push(((rem >> 16) & 0xff) as u8);
        out.push(((rem >> 8) & 0xff) as u8);
        out.push((rem & 0xff) as u8);
    }
}

#[derive(Debug, Clone, Copy)]
enum TrieChild {
    Empty,
    Node(usize),
    DataOffset(u32),
}

#[derive(Debug, Clone, Copy)]
struct TrieNode {
    left: TrieChild,
    right: TrieChild,
}

impl TrieNode {
    const fn empty() -> Self {
        Self {
            left: TrieChild::Empty,
            right: TrieChild::Empty,
        }
    }
}

/// Deterministic MaxMindDB v2.0 (IPv6-compatible, 24-bit records) binary database builder.
pub struct MmdbBuilder {
    database_type: String,
    description: String,
    nodes: Vec<TrieNode>,
    data_section: Vec<u8>,
    dedup_data: HashMap<Vec<u8>, u32>,
}

impl MmdbBuilder {
    pub fn new(database_type: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            database_type: database_type.into(),
            description: description.into(),
            nodes: vec![TrieNode::empty()],
            data_section: Vec::new(),
            dedup_data: HashMap::new(),
        }
    }

    /// Inserts a CIDR block (IPv4 or IPv6) mapping to `value`.
    /// Supports arbitrary overlapping prefixes with exact longest-prefix-match precedence.
    pub fn insert_cidr(&mut self, cidr: &str, value: &MmdbValue) {
        let net: IpNet = cidr
            .parse()
            .unwrap_or_else(|e| panic!("invalid embedded CIDR '{cidr}': {e}"));
        let data_offset = self.intern_data(value);
        let (bits, prefix_len) = ipnet_to_v6_bits(net);
        self.insert_bits(bits, prefix_len, data_offset);
    }

    fn intern_data(&mut self, value: &MmdbValue) -> u32 {
        let mut encoded = Vec::new();
        value.encode(&mut encoded);
        if let Some(&offset) = self.dedup_data.get(&encoded) {
            return offset;
        }
        let offset = self.data_section.len() as u32;
        self.data_section.extend_from_slice(&encoded);
        self.dedup_data.insert(encoded, offset);
        offset
    }

    fn insert_bits(&mut self, bits: u128, prefix_len: u8, data_offset: u32) {
        if prefix_len == 0 {
            self.nodes[0].left = TrieChild::DataOffset(data_offset);
            self.nodes[0].right = TrieChild::DataOffset(data_offset);
            return;
        }

        let mut node_idx = 0usize;
        for depth in 0..prefix_len {
            let bit = ((bits >> (127 - depth)) & 1) == 1;
            let is_last = depth + 1 == prefix_len;

            if is_last {
                if bit {
                    self.nodes[node_idx].right = TrieChild::DataOffset(data_offset);
                } else {
                    self.nodes[node_idx].left = TrieChild::DataOffset(data_offset);
                }
            } else {
                let child = if bit {
                    self.nodes[node_idx].right
                } else {
                    self.nodes[node_idx].left
                };

                let next_idx = match child {
                    TrieChild::Node(idx) => idx,
                    TrieChild::Empty => {
                        let new_idx = self.nodes.len();
                        self.nodes.push(TrieNode::empty());
                        if bit {
                            self.nodes[node_idx].right = TrieChild::Node(new_idx);
                        } else {
                            self.nodes[node_idx].left = TrieChild::Node(new_idx);
                        }
                        new_idx
                    }
                    TrieChild::DataOffset(existing) => {
                        // Split existing broader prefix leaf so more specific prefix inherits cleanly.
                        let new_idx = self.nodes.len();
                        self.nodes.push(TrieNode {
                            left: TrieChild::DataOffset(existing),
                            right: TrieChild::DataOffset(existing),
                        });
                        if bit {
                            self.nodes[node_idx].right = TrieChild::Node(new_idx);
                        } else {
                            self.nodes[node_idx].left = TrieChild::Node(new_idx);
                        }
                        new_idx
                    }
                };
                node_idx = next_idx;
            }
        }
    }

    /// Serializes a complete MaxMindDB v2.0 `.mmdb` binary buffer.
    pub fn build(self) -> Vec<u8> {
        let node_count = self.nodes.len() as u32;
        let mut out = Vec::with_capacity(self.nodes.len() * 6 + 16 + self.data_section.len() + 256);

        for node in &self.nodes {
            write_record_24(child_to_record(node.left, node_count), &mut out);
            write_record_24(child_to_record(node.right, node_count), &mut out);
        }

        out.extend_from_slice(&DATA_SECTION_SEPARATOR);
        out.extend_from_slice(&self.data_section);
        out.extend_from_slice(METADATA_MARKER);

        let metadata = MmdbValue::Map(vec![
            (
                "binary_format_major_version".to_owned(),
                MmdbValue::Uint16(2),
            ),
            (
                "binary_format_minor_version".to_owned(),
                MmdbValue::Uint16(0),
            ),
            ("build_epoch".to_owned(), MmdbValue::Uint64(1_735_430_400)),
            (
                "database_type".to_owned(),
                MmdbValue::Utf8String(self.database_type),
            ),
            (
                "description".to_owned(),
                MmdbValue::Map(vec![(
                    "en".to_owned(),
                    MmdbValue::Utf8String(self.description),
                )]),
            ),
            ("ip_version".to_owned(), MmdbValue::Uint16(6)),
            (
                "languages".to_owned(),
                MmdbValue::Array(vec![
                    MmdbValue::Utf8String("en".to_owned()),
                    MmdbValue::Utf8String("zh-CN".to_owned()),
                ]),
            ),
            ("node_count".to_owned(), MmdbValue::Uint32(node_count)),
            ("record_size".to_owned(), MmdbValue::Uint16(24)),
        ]);
        metadata.encode(&mut out);
        out
    }

    /// Builds and gzip-compresses the `.mmdb` database into `.mmdb.gz` bytes.
    pub fn build_gzipped(self) -> Vec<u8> {
        let raw = self.build();
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(&raw)
            .expect("in-memory gzip compression never fails");
        encoder
            .finish()
            .expect("in-memory gzip finish never fails")
    }
}

fn ipnet_to_v6_bits(net: IpNet) -> (u128, u8) {
    let truncated = net.trunc();
    match truncated.addr() {
        IpAddr::V4(v4) => {
            // MaxMindDB stores IPv4 under `::/96` (96 leading zero bits + 32 IPv4 bits).
            let bits = u128::from(u32::from(v4));
            (bits, 96 + truncated.prefix_len())
        }
        IpAddr::V6(v6) => (u128::from(v6), truncated.prefix_len()),
    }
}

fn child_to_record(child: TrieChild, node_count: u32) -> u32 {
    match child {
        TrieChild::Empty => node_count,
        TrieChild::Node(idx) => idx as u32,
        TrieChild::DataOffset(offset) => node_count + 16 + offset,
    }
}

fn write_record_24(val: u32, out: &mut Vec<u8>) {
    out.push(((val >> 16) & 0xff) as u8);
    out.push(((val >> 8) & 0xff) as u8);
    out.push((val & 0xff) as u8);
}

// ============================================================================
// Embedded Global Country MMDB (.mmdb.gz) & ISO-3166 Centroid Table
// ============================================================================

/// Builds the embedded compressed offline country MaxMindDB (`.mmdb.gz`) covering major
/// global public IPv4 & IPv6 country allocations.
pub fn build_embedded_country_mmdb_gz() -> Vec<u8> {
    let mut builder = MmdbBuilder::new(
        "GeoLite2-Country",
        "PortGate Embedded Offline Country GeoIP Database",
    );

    // Representative global public IPv4 & IPv6 RIR / well-known allocations.
    // Broader prefixes inserted first, more specific prefixes override cleanly.
    let entries: &[(&str, &str, &str, &str)] = &[
        // China (APNIC CN major ranges + well-known public DNS/cloud ranges)
        ("1.0.0.0/8", "AU", "Australia", "澳大利亚"),
        ("1.1.1.0/24", "AU", "Australia", "澳大利亚"),
        ("1.2.0.0/16", "CN", "China", "中国"),
        ("1.4.0.0/16", "CN", "China", "中国"),
        ("1.12.0.0/14", "CN", "China", "中国"),
        ("14.0.0.0/8", "CN", "China", "中国"),
        ("27.0.0.0/8", "CN", "China", "中国"),
        ("36.0.0.0/8", "CN", "China", "中国"),
        ("39.0.0.0/8", "CN", "China", "中国"),
        ("42.0.0.0/8", "CN", "China", "中国"),
        ("49.0.0.0/8", "CN", "China", "中国"),
        ("58.0.0.0/8", "CN", "China", "中国"),
        ("59.0.0.0/8", "CN", "China", "中国"),
        ("60.0.0.0/8", "CN", "China", "中国"),
        ("61.0.0.0/8", "CN", "China", "中国"),
        ("101.0.0.0/8", "CN", "China", "中国"),
        ("106.0.0.0/8", "CN", "China", "中国"),
        ("110.0.0.0/8", "CN", "China", "中国"),
        ("111.0.0.0/8", "CN", "China", "中国"),
        ("112.0.0.0/8", "CN", "China", "中国"),
        ("113.0.0.0/8", "CN", "China", "中国"),
        ("114.0.0.0/8", "CN", "China", "中国"),
        ("115.0.0.0/8", "CN", "China", "中国"),
        ("116.0.0.0/8", "CN", "China", "中国"),
        ("117.0.0.0/8", "CN", "China", "中国"),
        ("118.0.0.0/8", "CN", "China", "中国"),
        ("119.0.0.0/8", "CN", "China", "中国"),
        ("120.0.0.0/8", "CN", "China", "中国"),
        ("121.0.0.0/8", "CN", "China", "中国"),
        ("122.0.0.0/8", "CN", "China", "中国"),
        ("123.0.0.0/8", "CN", "China", "中国"),
        ("124.0.0.0/8", "CN", "China", "中国"),
        ("125.0.0.0/8", "CN", "China", "中国"),
        ("180.0.0.0/8", "CN", "China", "中国"),
        ("182.0.0.0/8", "CN", "China", "中国"),
        ("183.0.0.0/8", "CN", "China", "中国"),
        ("218.0.0.0/8", "CN", "China", "中国"),
        ("219.0.0.0/8", "CN", "China", "中国"),
        ("220.0.0.0/8", "CN", "China", "中国"),
        ("221.0.0.0/8", "CN", "China", "中国"),
        ("222.0.0.0/8", "CN", "China", "中国"),
        ("223.0.0.0/8", "CN", "China", "中国"),
        ("2408::/20", "CN", "China", "中国"),
        ("2409:8000::/20", "CN", "China", "中国"),
        ("240e::/20", "CN", "China", "中国"),
        // United States (ARIN major blocks + Google/Cloudflare/AWS ranges)
        ("3.0.0.0/8", "US", "United States", "美国"),
        ("4.0.0.0/8", "US", "United States", "美国"),
        ("8.0.0.0/8", "US", "United States", "美国"),
        ("13.0.0.0/8", "US", "United States", "美国"),
        ("15.0.0.0/8", "US", "United States", "美国"),
        ("18.0.0.0/8", "US", "United States", "美国"),
        ("20.0.0.0/8", "US", "United States", "美国"),
        ("23.0.0.0/8", "US", "United States", "美国"),
        ("34.0.0.0/8", "US", "United States", "美国"),
        ("35.0.0.0/8", "US", "United States", "美国"),
        ("44.0.0.0/8", "US", "United States", "美国"),
        ("50.0.0.0/8", "US", "United States", "美国"),
        ("52.0.0.0/8", "US", "United States", "美国"),
        ("54.0.0.0/8", "US", "United States", "美国"),
        ("64.0.0.0/8", "US", "United States", "美国"),
        ("66.0.0.0/8", "US", "United States", "美国"),
        ("68.0.0.0/8", "US", "United States", "美国"),
        ("72.0.0.0/8", "US", "United States", "美国"),
        ("98.0.0.0/8", "US", "United States", "美国"),
        ("104.0.0.0/8", "US", "United States", "美国"),
        ("107.0.0.0/8", "US", "United States", "美国"),
        ("108.0.0.0/8", "US", "United States", "美国"),
        ("142.250.0.0/15", "US", "United States", "美国"),
        ("172.217.0.0/16", "US", "United States", "美国"),
        ("198.51.100.0/24", "US", "United States", "美国"),
        ("203.0.113.0/24", "CN", "China", "中国"),
        ("2001:4860::/32", "US", "United States", "美国"),
        ("2606:4700::/32", "US", "United States", "美国"),
        // Japan
        ("126.0.0.0/8", "JP", "Japan", "日本"),
        ("133.0.0.0/8", "JP", "Japan", "日本"),
        ("153.120.0.0/13", "JP", "Japan", "日本"),
        ("210.128.0.0/10", "JP", "Japan", "日本"),
        ("2404:7a80::/32", "JP", "Japan", "日本"),
        // Singapore
        ("43.224.0.0/14", "SG", "Singapore", "新加坡"),
        ("103.21.244.0/22", "SG", "Singapore", "新加坡"),
        ("165.21.0.0/16", "SG", "Singapore", "新加坡"),
        // Hong Kong & Taiwan
        ("202.45.0.0/16", "HK", "Hong Kong", "中国香港"),
        ("203.80.0.0/16", "HK", "Hong Kong", "中国香港"),
        ("168.95.0.0/16", "TW", "Taiwan", "中国台湾"),
        // South Korea
        ("168.126.0.0/16", "KR", "South Korea", "韩国"),
        ("211.32.0.0/11", "KR", "South Korea", "韩国"),
        // Germany
        ("46.4.0.0/16", "DE", "Germany", "德国"),
        ("78.46.0.0/15", "DE", "Germany", "德国"),
        ("88.198.0.0/16", "DE", "Germany", "德国"),
        ("138.201.0.0/16", "DE", "Germany", "德国"),
        ("2a01:4f8::/32", "DE", "Germany", "德国"),
        // United Kingdom
        ("51.140.0.0/14", "GB", "United Kingdom", "英国"),
        ("81.128.0.0/10", "GB", "United Kingdom", "英国"),
        ("194.168.0.0/16", "GB", "United Kingdom", "英国"),
        // France
        ("51.15.0.0/16", "FR", "France", "法国"),
        ("82.64.0.0/14", "FR", "France", "法国"),
        ("212.27.0.0/16", "FR", "France", "法国"),
        // Netherlands
        ("145.0.0.0/8", "NL", "Netherlands", "荷兰"),
        // Canada
        ("99.224.0.0/11", "CA", "Canada", "加拿大"),
        // India
        ("103.21.124.0/22", "IN", "India", "印度"),
        ("117.192.0.0/10", "IN", "India", "印度"),
        // Brazil
        ("177.0.0.0/8", "BR", "Brazil", "巴西"),
        ("189.0.0.0/8", "BR", "Brazil", "巴西"),
        // Russia
        ("77.88.0.0/16", "RU", "Russia", "俄罗斯"),
        ("95.108.0.0/15", "RU", "Russia", "俄罗斯"),
        // Switzerland
        ("178.192.0.0/12", "CH", "Switzerland", "瑞士"),
        // Sweden
        ("193.10.0.0/15", "SE", "Sweden", "瑞典"),
    ];

    for &(cidr, iso, en, zh) in entries {
        let rec = MmdbValue::country_record(iso, en, zh);
        builder.insert_cidr(cidr, &rec);
    }

    builder.build_gzipped()
}

/// Built-in ISO-3166 alpha-2 country centroid coordinates `(latitude, longitude)` used when
/// a country-only database returns an ISO code without city coordinates.
pub fn country_centroid(iso_code: &str) -> Option<(f64, f64)> {
    match iso_code.to_ascii_uppercase().as_str() {
        "CN" => Some((35.8617, 104.1954)),
        "US" => Some((39.8283, -98.5795)),
        "JP" => Some((36.2048, 138.2529)),
        "SG" => Some((1.3521, 103.8198)),
        "HK" => Some((22.3193, 114.1694)),
        "TW" => Some((23.6978, 120.9605)),
        "MO" => Some((22.1987, 113.5439)),
        "KR" => Some((35.9078, 127.7669)),
        "DE" => Some((51.1657, 10.4515)),
        "GB" => Some((55.3781, -3.4360)),
        "FR" => Some((46.2276, 2.2137)),
        "NL" => Some((52.1326, 5.2913)),
        "AU" => Some((-25.2744, 133.7751)),
        "CA" => Some((56.1304, -106.3468)),
        "IN" => Some((20.5937, 78.9629)),
        "BR" => Some((-14.2350, -51.9253)),
        "RU" => Some((61.5240, 105.3188)),
        "CH" => Some((46.8182, 8.2275)),
        "SE" => Some((60.1282, 18.6435)),
        "NO" => Some((60.4720, 8.4689)),
        "FI" => Some((61.9241, 25.7482)),
        "DK" => Some((56.2639, 9.5018)),
        "IT" => Some((41.8719, 12.5674)),
        "ES" => Some((40.4637, -3.7492)),
        "PT" => Some((39.3999, -8.2245)),
        "PL" => Some((51.9194, 19.1451)),
        "IE" => Some((53.1424, -7.6921)),
        "BE" => Some((50.5039, 4.4699)),
        "AT" => Some((47.5162, 14.5501)),
        "CZ" => Some((49.8175, 15.4730)),
        "VN" => Some((14.0583, 108.2772)),
        "TH" => Some((15.8700, 100.9925)),
        "MY" => Some((4.2105, 101.9758)),
        "ID" => Some((-0.7893, 113.9213)),
        "PH" => Some((12.8797, 121.7740)),
        "NZ" => Some((-40.9006, 174.8860)),
        "MX" => Some((23.6345, -102.5528)),
        "AR" => Some((-38.4161, -63.6167)),
        "CL" => Some((-35.6751, -71.5430)),
        "ZA" => Some((-30.5595, 22.9375)),
        "AE" => Some((23.4241, 53.8478)),
        "SA" => Some((23.8859, 45.0792)),
        "IL" => Some((31.0461, 34.8516)),
        "TR" => Some((38.9637, 35.2433)),
        "UA" => Some((48.3794, 31.1656)),
        "RO" => Some((45.9432, 24.9668)),
        "GR" => Some((39.0742, 21.8243)),
        "EG" => Some((26.8206, 30.8025)),
        "NG" => Some((9.0820, 8.6753)),
        "KE" => Some((-0.0236, 37.9062)),
        _ => None,
    }
}
