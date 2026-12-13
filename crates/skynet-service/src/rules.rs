//! 规则引擎：匹配、排序、内置规则和持久化。
//!
//! 匹配顺序（和 [`skynet_ipc::Rule`] 的文档一致）：`priority` 大的优先；相同时条件更具体的
//! 优先；再相同时"拒绝"先于"询问"先于"放行"；最后按编号。第一条匹配的规则决定结果，
//! 没有规则匹配时询问用户。

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use skynet_ipc::{Direction, Protocol, Rule, RuleAction};

/// 用户规则的编号从这里开始，之前的留给内置规则。
pub const FIRST_USER_RULE_ID: u64 = 1000;
/// 内置规则的优先级：低于用户规则的默认优先级 0，所以用户规则总能覆盖它们。
pub const BUILTIN_PRIORITY: i32 = -100;

/// 一次连接里和规则有关的事实。
#[derive(Debug, Clone)]
pub struct Facts<'a> {
    pub app_path: &'a str,
    /// 签名者。只有签名有效时才填。
    pub publisher: Option<&'a str>,
    pub sha256: Option<&'a str>,
    pub direction: Direction,
    pub protocol: Protocol,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub remote_host: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Block,
    Ask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub verdict: Verdict,
    /// 做出决定的规则；没有规则匹配时为空。
    pub rule_id: Option<u64>,
    /// 同样的程序、方向、协议、远端地址和端口，换一个域名可能得到不同的结果。
    /// 这样的决定不能交给驱动按地址缓存。
    pub host_sensitive: bool,
    /// 结果依赖文件哈希或签名者。驱动缓存只认路径，同路径换二进制会误用旧裁决。
    pub identity_sensitive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleError {
    /// 规则内容不合法，附带给用户看的说明。
    Invalid(String),
    NotFound,
    /// 内置规则不能删除。
    Builtin,
}

impl std::fmt::Display for RuleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleError::Invalid(message) => f.write_str(message),
            RuleError::NotFound => f.write_str("没有这条规则"),
            RuleError::Builtin => f.write_str("内置规则不能删除，只能停用"),
        }
    }
}

// ---------------------------------------------------------------------------
// 匹配条件
// ---------------------------------------------------------------------------

/// 不区分大小写、`*` 匹配任意一段字符的路径模式。
#[derive(Debug, Clone)]
struct Glob {
    /// 按 `*` 切开的各段，已转小写。
    parts: Vec<String>,
}

/// 自动规则不能把空路径或通配符变成对多个程序的授权。
pub(crate) fn reliable_identity(path: &str) -> bool {
    if path.eq_ignore_ascii_case("System") {
        return true;
    }
    if path.trim() != path || path.contains(['*', '?', '/', '\0', '\u{fffd}']) {
        return false;
    }
    let rest = if path.as_bytes().get(1..3) == Some(b":\\") && path.as_bytes()[0].is_ascii_alphabetic() {
        &path[3..]
    } else if let Some(unc) = path.strip_prefix(r"\\") {
        if unc.split('\\').count() < 3 {
            return false;
        }
        unc
    } else if path.to_ascii_lowercase().starts_with(r"\device\") {
        &path[8..]
    } else {
        return false;
    };
    rest.split('\\')
        .all(|part| !matches!(part, "" | "." | "..") && !part.contains(':'))
}

fn normalize_path(text: &str) -> String {
    text.trim().replace('/', "\\").to_lowercase()
}

impl Glob {
    fn new(pattern: &str) -> Glob {
        Glob {
            parts: normalize_path(pattern).split('*').map(str::to_owned).collect(),
        }
    }

    fn matches(&self, text: &str) -> bool {
        let text = normalize_path(text);
        let (first, rest) = self.parts.split_first().expect("split 至少产生一段");
        if rest.is_empty() {
            return text == *first;
        }
        let Some(mut remaining) = text.strip_prefix(first.as_str()) else {
            return false;
        };
        let (last, middle) = rest.split_last().expect("已经检查过非空");
        for part in middle {
            match remaining.find(part.as_str()) {
                Some(position) => remaining = &remaining[position + part.len()..],
                None => return false,
            }
        }
        remaining.ends_with(last.as_str())
    }
}

#[derive(Debug, Clone)]
enum HostPattern {
    Exact(String),
    /// 形如 `.example.com`：匹配所有子域名，不含 `example.com` 本身。
    Suffix(String),
}

impl HostPattern {
    fn parse(text: &str) -> Result<HostPattern, String> {
        let text = text.trim().trim_end_matches('.').to_ascii_lowercase();
        let (name, wildcard) = match text.strip_prefix("*.") {
            Some(rest) => (rest, true),
            None => (text.as_str(), false),
        };
        let valid = !name.is_empty()
            && name.len() <= 253
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b':'))
            && !name.contains("..");
        if !valid {
            return Err(format!("域名 \"{text}\" 不合法（可以写 example.com 或 *.example.com）"));
        }
        Ok(if wildcard {
            HostPattern::Suffix(format!(".{name}"))
        } else {
            HostPattern::Exact(name.to_owned())
        })
    }

    fn matches(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.');
        match self {
            HostPattern::Exact(name) => host.eq_ignore_ascii_case(name),
            HostPattern::Suffix(suffix) => {
                host.len() > suffix.len()
                    && host.is_char_boundary(host.len() - suffix.len())
                    && host[host.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
            }
        }
    }
}

/// 一个 IP 或 CIDR 网段。
#[derive(Debug, Clone, Copy)]
struct IpNet {
    network: IpAddr,
    prefix: u8,
}

fn ip_bits(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(v4) => (u32::from(v4) as u128, 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    }
}

impl IpNet {
    fn parse(text: &str) -> Result<IpNet, String> {
        let text = text.trim();
        let invalid = || format!("地址 \"{text}\" 不合法（可以写 10.1.2.3、10.0.0.0/8 或 2001:db8::/32）");
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let network: IpAddr = address.trim().parse().map_err(|_| invalid())?;
        let width = ip_bits(network).1;
        let prefix = match prefix {
            Some(prefix) => prefix.trim().parse::<u8>().map_err(|_| invalid())?,
            None => width,
        };
        if prefix > width {
            return Err(invalid());
        }
        Ok(IpNet { network, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        // IPv4 映射的 IPv6 地址按 IPv4 比较。
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        let (network, width) = ip_bits(self.network);
        let (candidate, candidate_width) = ip_bits(ip);
        if width != candidate_width {
            return false;
        }
        if self.prefix == 0 {
            return true;
        }
        let shift = (width - self.prefix) as u32;
        (network >> shift) == (candidate >> shift)
    }
}

/// 端口列表，例如 `443`、`80,443`、`8000-8100`。
#[derive(Debug, Clone)]
struct PortSet {
    ranges: Vec<(u16, u16)>,
}

impl PortSet {
    fn parse(text: &str) -> Result<PortSet, String> {
        let invalid = || format!("端口 \"{}\" 不合法（可以写 443、80,443 或 8000-8100）", text.trim());
        let mut ranges = Vec::new();
        for item in text.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let (low, high) = match item.split_once('-') {
                Some((low, high)) => (low.trim(), high.trim()),
                None => (item, item),
            };
            let low: u16 = low.parse().map_err(|_| invalid())?;
            let high: u16 = high.parse().map_err(|_| invalid())?;
            if low > high {
                return Err(invalid());
            }
            ranges.push((low, high));
        }
        if ranges.is_empty() {
            return Err(invalid());
        }
        Ok(PortSet { ranges })
    }

    fn contains(&self, port: u16) -> bool {
        self.ranges.iter().any(|&(low, high)| (low..=high).contains(&port))
    }
}

// ---------------------------------------------------------------------------
// 编译后的规则
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Compiled {
    rule: Rule,
    app: Option<Glob>,
    publisher: Option<String>,
    sha256: Option<String>,
    host: Option<HostPattern>,
    ip: Option<IpNet>,
    ports: Option<PortSet>,
    /// 设置了多少个条件。
    specificity: u32,
}

fn clean(value: &Option<String>) -> Option<String> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

impl Compiled {
    /// 校验并规范化一条规则。
    fn new(mut rule: Rule) -> Result<Compiled, RuleError> {
        rule.name = rule.name.trim().to_owned();
        if rule.from_prompt && !rule.app_path.as_deref().is_some_and(reliable_identity) {
            return Err(RuleError::Invalid("询问生成的规则必须保留明确的程序路径".into()));
        }
        rule.app_path = clean(&rule.app_path);
        rule.publisher = clean(&rule.publisher);
        rule.sha256 = clean(&rule.sha256).map(|hash| hash.to_ascii_lowercase());
        rule.remote_host = clean(&rule.remote_host).map(|host| host.to_ascii_lowercase());
        rule.remote_ip = clean(&rule.remote_ip);
        rule.remote_ports = clean(&rule.remote_ports);

        if let Some(hash) = &rule.sha256 {
            if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(RuleError::Invalid("SHA-256 应当是 64 位十六进制字符".into()));
            }
        }
        let host = rule
            .remote_host
            .as_deref()
            .map(HostPattern::parse)
            .transpose()
            .map_err(RuleError::Invalid)?;
        let ip = rule
            .remote_ip
            .as_deref()
            .map(IpNet::parse)
            .transpose()
            .map_err(RuleError::Invalid)?;
        let ports = rule
            .remote_ports
            .as_deref()
            .map(PortSet::parse)
            .transpose()
            .map_err(RuleError::Invalid)?;

        let specificity = [
            rule.app_path.is_some(),
            rule.publisher.is_some(),
            rule.sha256.is_some(),
            rule.direction.is_some(),
            rule.protocol.is_some(),
            rule.remote_host.is_some(),
            rule.remote_ip.is_some(),
            rule.remote_ports.is_some(),
        ]
        .iter()
        .filter(|&&set| set)
        .count() as u32;

        Ok(Compiled {
            app: rule.app_path.as_deref().map(Glob::new),
            publisher: rule.publisher.as_deref().map(str::to_lowercase),
            sha256: rule.sha256.clone(),
            host,
            ip,
            ports,
            specificity,
            rule,
        })
    }

    fn live(&self, now: i64) -> bool {
        self.rule.enabled && self.rule.expires_at.is_none_or(|expires| expires > now)
    }

    /// 除域名、签名者和哈希以外的条件是否都满足（路径、方向、协议、地址、端口）。
    fn matches_except_host_and_identity(&self, facts: &Facts<'_>) -> bool {
        if let Some(app) = &self.app {
            if !app.matches(facts.app_path) {
                return false;
            }
        }
        if self.rule.direction.is_some_and(|direction| direction != facts.direction) {
            return false;
        }
        if self.rule.protocol.is_some_and(|protocol| protocol != facts.protocol) {
            return false;
        }
        if self.ip.is_some_and(|net| !net.contains(facts.remote_ip)) {
            return false;
        }
        if let Some(ports) = &self.ports {
            if !ports.contains(facts.remote_port) {
                return false;
            }
        }
        true
    }

    fn matches_identity(&self, facts: &Facts<'_>) -> bool {
        if let Some(publisher) = &self.publisher {
            if facts.publisher.map(str::to_lowercase).as_deref() != Some(publisher.as_str()) {
                return false;
            }
        }
        if let Some(hash) = &self.sha256 {
            if !facts.sha256.is_some_and(|actual| actual.eq_ignore_ascii_case(hash)) {
                return false;
            }
        }
        true
    }

    fn matches_host(&self, facts: &Facts<'_>) -> bool {
        match &self.host {
            None => true,
            // 不知道域名的连接不匹配任何带域名条件的规则。
            Some(pattern) => facts.remote_host.is_some_and(|host| pattern.matches(host)),
        }
    }

    fn action_rank(&self) -> u8 {
        match self.rule.action {
            RuleAction::Block => 0,
            RuleAction::Ask => 1,
            RuleAction::Allow => 2,
        }
    }
}

// ---------------------------------------------------------------------------
// 内置规则
// ---------------------------------------------------------------------------

fn builtin_rules() -> Vec<Rule> {
    let base = |id: u64, name: &str| Rule {
        id,
        name: name.to_owned(),
        enabled: true,
        action: RuleAction::Allow,
        priority: BUILTIN_PRIORITY,
        builtin: true,
        ..Rule::default()
    };
    vec![
        Rule {
            direction: Some(Direction::Outbound),
            remote_ports: Some("53".into()),
            ..base(1, "DNS 查询")
        },
        Rule {
            direction: Some(Direction::Outbound),
            protocol: Some(Protocol::Udp),
            remote_ports: Some("67,68,546,547".into()),
            ..base(2, "DHCP（自动获取地址）")
        },
        Rule {
            direction: Some(Direction::Outbound),
            protocol: Some(Protocol::Udp),
            remote_ports: Some("123".into()),
            ..base(3, "网络时间同步（NTP）")
        },
        Rule {
            protocol: Some(Protocol::Udp),
            remote_ports: Some("1900,5353,5355".into()),
            ..base(4, "本地网络发现（SSDP / mDNS / LLMNR）")
        },
        Rule {
            app_path: Some("System".into()),
            protocol: Some(Protocol::Icmp),
            ..base(5, "系统内核的 ICMP（邻居发现、路径 MTU 探测）")
        },
        // 每次开机、每次网卡变化内核都会向 224.0.0.22 报告组播成员关系（IGMP，协议号 2）。
        // 不放行的话阻止模式下每次开机都要为 "System" 弹一次询问。
        Rule {
            app_path: Some("System".into()),
            protocol: Some(Protocol::Other),
            remote_ip: Some("224.0.0.0/4".into()),
            ..base(6, "系统内核的组播成员报告（IGMP）")
        },
    ]
}

// ---------------------------------------------------------------------------
// 引擎
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Default)]
struct RuleFile {
    next_id: u64,
    rules: Vec<Rule>,
}

#[derive(Clone)]
pub struct RuleEngine {
    /// 按匹配顺序排好。
    rules: Vec<Compiled>,
    next_id: u64,
    path: Option<PathBuf>,
    /// 有还没写盘的改动（包括命中计数）。
    dirty: bool,
}

impl RuleEngine {
    /// 只有内置规则、不落盘的引擎。
    pub fn in_memory() -> RuleEngine {
        let mut engine = RuleEngine {
            rules: Vec::new(),
            next_id: FIRST_USER_RULE_ID,
            path: None,
            dirty: false,
        };
        engine.merge(Vec::new());
        engine
    }

    /// 从文件加载；文件不存在时只有内置规则。
    pub fn load(path: &Path) -> Result<RuleEngine> {
        let file: RuleFile = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("规则文件 {} 格式不对", path.display()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => RuleFile::default(),
            Err(error) => return Err(error).with_context(|| format!("读取 {} 失败", path.display())),
        };
        let mut engine = RuleEngine {
            rules: Vec::new(),
            next_id: file.next_id.max(FIRST_USER_RULE_ID),
            path: Some(path.to_owned()),
            dirty: false,
        };
        engine.merge(file.rules);
        Ok(engine)
    }

    /// 把保存下来的规则和当前版本的内置规则合在一起：内置规则的内容以程序为准，
    /// 只沿用保存下来的启用状态和命中计数。
    fn merge(&mut self, saved: Vec<Rule>) {
        let mut rules = Vec::new();
        for mut builtin in builtin_rules() {
            if let Some(previous) = saved.iter().find(|rule| rule.id == builtin.id) {
                builtin.enabled = previous.enabled;
                builtin.hits = previous.hits;
                builtin.last_hit_at = previous.last_hit_at;
            }
            rules.push(builtin);
        }
        rules.extend(
            saved
                .into_iter()
                .filter(|rule| rule.id >= FIRST_USER_RULE_ID)
                .map(|rule| Rule { builtin: false, ..rule }),
        );

        self.rules.clear();
        for rule in rules {
            self.next_id = self.next_id.max(rule.id + 1);
            match Compiled::new(rule) {
                Ok(compiled) => self.rules.push(compiled),
                Err(error) => tracing::warn!(%error, "忽略一条无法解析的规则"),
            }
        }
        self.sort();
    }

    fn sort(&mut self) {
        self.rules.sort_by(|a, b| {
            b.rule
                .priority
                .cmp(&a.rule.priority)
                .then(b.specificity.cmp(&a.specificity))
                .then(a.action_rank().cmp(&b.action_rank()))
                .then(a.rule.id.cmp(&b.rule.id))
        });
    }

    /// 所有规则，按编号排列（内置规则在前）。
    pub fn list(&self) -> Vec<Rule> {
        let mut rules: Vec<Rule> = self.rules.iter().map(|compiled| compiled.rule.clone()).collect();
        rules.sort_by_key(|rule| rule.id);
        rules
    }

    /// 新建（`id` 为 0）或修改一条规则。内置规则只能改启用状态。
    pub fn save_rule(&mut self, mut rule: Rule, now: i64) -> Result<Rule, RuleError> {
        if rule.id == 0 {
            rule.id = self.next_id;
            rule.created_at = now;
            rule.hits = 0;
            rule.last_hit_at = None;
            rule.builtin = false;
            if rule.name.trim().is_empty() {
                return Err(RuleError::Invalid("规则需要一个名字".into()));
            }
            let compiled = Compiled::new(rule)?;
            self.next_id += 1;
            let saved = compiled.rule.clone();
            self.rules.push(compiled);
            self.sort();
            self.dirty = true;
            return Ok(saved);
        }

        let index = self
            .rules
            .iter()
            .position(|compiled| compiled.rule.id == rule.id)
            .ok_or(RuleError::NotFound)?;
        let existing = &self.rules[index].rule;
        let updated = if existing.builtin {
            Rule {
                enabled: rule.enabled,
                ..existing.clone()
            }
        } else {
            if rule.name.trim().is_empty() {
                return Err(RuleError::Invalid("规则需要一个名字".into()));
            }
            Rule {
                builtin: false,
                from_prompt: existing.from_prompt || rule.from_prompt,
                created_at: existing.created_at,
                hits: existing.hits,
                last_hit_at: existing.last_hit_at,
                ..rule
            }
        };
        let compiled = Compiled::new(updated)?;
        let saved = compiled.rule.clone();
        self.rules[index] = compiled;
        self.sort();
        self.dirty = true;
        Ok(saved)
    }

    pub fn delete(&mut self, id: u64) -> Result<(), RuleError> {
        let index = self
            .rules
            .iter()
            .position(|compiled| compiled.rule.id == id)
            .ok_or(RuleError::NotFound)?;
        if self.rules[index].rule.builtin {
            return Err(RuleError::Builtin);
        }
        self.rules.remove(index);
        self.dirty = true;
        Ok(())
    }

    fn evaluate(&self, facts: &Facts<'_>, now: i64) -> (Decision, Option<usize>) {
        let mut host_sensitive = false;
        let mut identity_sensitive = false;
        let mut winner = None;
        for (index, compiled) in self.rules.iter().enumerate() {
            if !compiled.live(now) || !compiled.matches_except_host_and_identity(facts) {
                continue;
            }
            // 同路径换二进制后，带哈希/签名者的规则可能突然适用或不再适用。
            if compiled.publisher.is_some() || compiled.sha256.is_some() {
                identity_sensitive = true;
            }
            if !compiled.matches_identity(facts) {
                continue;
            }
            if compiled.host.is_some() {
                host_sensitive = true;
            }
            if winner.is_none() && compiled.matches_host(facts) {
                winner = Some(index);
            }
        }
        let decision = match winner {
            Some(index) => {
                let rule = &self.rules[index].rule;
                Decision {
                    verdict: match rule.action {
                        RuleAction::Allow => Verdict::Allow,
                        RuleAction::Block => Verdict::Block,
                        RuleAction::Ask => Verdict::Ask,
                    },
                    rule_id: Some(rule.id),
                    host_sensitive,
                    identity_sensitive,
                }
            }
            None => Decision {
                verdict: Verdict::Ask,
                rule_id: None,
                host_sensitive,
                identity_sensitive,
            },
        };
        (decision, winner)
    }

    /// 对一次连接做出决定，并给命中的规则计数。
    pub fn decide(&mut self, facts: &Facts<'_>, now: i64) -> Decision {
        let (decision, winner) = self.evaluate(facts, now);
        if let Some(index) = winner {
            let rule = &mut self.rules[index].rule;
            rule.hits += 1;
            rule.last_hit_at = Some(now);
            self.dirty = true;
        }
        decision
    }

    /// 和 [`decide`](Self::decide) 一样，但不计数。
    pub fn peek(&self, facts: &Facts<'_>, now: i64) -> Decision {
        self.evaluate(facts, now).0
    }

    /// 给一条规则补记一次命中（驱动缓存替它做了决定）。
    pub fn record_hit(&mut self, id: u64, now: i64) {
        if let Some(compiled) = self.rules.iter_mut().find(|compiled| compiled.rule.id == id) {
            compiled.rule.hits += 1;
            compiled.rule.last_hit_at = Some(now);
            self.dirty = true;
        }
    }

    /// 删掉已经过期的规则。有规则被删掉时返回 true。
    pub fn expire(&mut self, now: i64) -> bool {
        let before = self.rules.len();
        self.rules
            .retain(|compiled| compiled.rule.expires_at.is_none_or(|expires| expires > now));
        let changed = self.rules.len() != before;
        if changed {
            self.dirty = true;
        }
        changed
    }

    /// 有没有生效中的规则用到了文件哈希。
    pub fn needs_sha256(&self) -> bool {
        self.rules
            .iter()
            .any(|compiled| compiled.rule.enabled && compiled.sha256.is_some())
    }

    /// 合并写盘期间新增的计数。规则增删改、到期和快照持久化已由写入锁串行化。
    pub(crate) fn merge_hits(&mut self, live: &Self) {
        let hits: std::collections::HashMap<_, _> = live
            .rules
            .iter()
            .map(|c| (c.rule.id, (c.rule.hits, c.rule.last_hit_at)))
            .collect();
        for compiled in &mut self.rules {
            let rule = &mut compiled.rule;
            if let Some(&(count, at)) = hits.get(&rule.id) {
                if count != rule.hits || at != rule.last_hit_at {
                    rule.hits = count;
                    rule.last_hit_at = at;
                    self.dirty = true;
                }
            }
        }
    }

    pub(crate) fn dirty(&self) -> bool {
        self.dirty
    }

    pub(crate) fn restore_dirty(&mut self, previous: &Self) {
        self.dirty = previous.dirty;
    }

    /// 仅会话规则发生变化时，无须写持久文件，既有计数仍按原计划写回。
    pub(crate) fn durable_changed(&self, other: &Self) -> bool {
        let durable = |rule: &&Compiled| !rule.rule.session_only;
        self.rules
            .iter()
            .filter(durable)
            .map(|c| &c.rule)
            .ne(other.rules.iter().filter(durable).map(|c| &c.rule))
    }

    /// 有改动时写盘。只在本次运行期间有效的规则不写。
    /// 写失败时保持 dirty，好让定时和关机时的持久化再试一次。
    pub fn persist(&mut self) -> Result<()> {
        if !self.dirty {
            return Ok(());
        }
        let Some(path) = &self.path else {
            // 没有落盘位置（测试用的内存引擎）：改动不必再记。
            self.dirty = false;
            return Ok(());
        };
        let file = RuleFile {
            next_id: self.next_id,
            rules: self
                .list()
                .into_iter()
                .filter(|rule| !rule.session_only)
                .collect(),
        };
        crate::util::write_json_atomic(path, &file)?;
        self.dirty = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts<'a>(app: &'a str, ip: &str, port: u16, host: Option<&'a str>) -> Facts<'a> {
        Facts {
            app_path: app,
            publisher: None,
            sha256: None,
            direction: Direction::Outbound,
            protocol: Protocol::Tcp,
            remote_ip: ip.parse().unwrap(),
            remote_port: port,
            remote_host: host,
        }
    }

    fn rule(name: &str, action: RuleAction) -> Rule {
        Rule {
            name: name.into(),
            enabled: true,
            action,
            ..Rule::default()
        }
    }

    const CHROME: &str = r"C:\Program Files\Google\Chrome\Application\chrome.exe";

    #[test]
    fn glob_matching() {
        let exact = Glob::new(r"C:\Windows\System32\svchost.exe");
        assert!(exact.matches(r"c:\windows\system32\SVCHOST.EXE"));
        assert!(exact.matches("C:/Windows/System32/svchost.exe"));
        assert!(!exact.matches(r"C:\Windows\System32\svchost.exe.bak"));

        let any_in_dir = Glob::new(r"C:\Program Files\App\*");
        assert!(any_in_dir.matches(r"C:\Program Files\App\bin\tool.exe"));
        assert!(!any_in_dir.matches(r"C:\Program Files\Apple\tool.exe"));

        let versioned = Glob::new(r"C:\Users\*\AppData\Local\app-*\app.exe");
        assert!(versioned.matches(r"C:\Users\me\AppData\Local\app-1.2.3\app.exe"));
        assert!(!versioned.matches(r"C:\Users\me\AppData\Local\app-1.2.3\other.exe"));

        // 前后两段不能重叠使用同一批字符。
        let overlap = Glob::new("ab*ba");
        assert!(overlap.matches("abba"));
        assert!(!overlap.matches("aba"));

        assert!(Glob::new("*").matches("anything"));
        assert!(Glob::new("*.exe").matches(r"C:\x\程序.EXE"));
    }

    #[test]
    fn host_patterns() {
        let exact = HostPattern::parse("Example.COM.").unwrap();
        assert!(exact.matches("example.com"));
        assert!(!exact.matches("www.example.com"));

        let wildcard = HostPattern::parse("*.example.com").unwrap();
        assert!(wildcard.matches("www.example.com"));
        assert!(wildcard.matches("a.b.EXAMPLE.com"));
        assert!(!wildcard.matches("example.com"));
        assert!(!wildcard.matches("badexample.com"));

        assert!(HostPattern::parse("").is_err());
        assert!(HostPattern::parse("*.").is_err());
        assert!(HostPattern::parse("exa mple.com").is_err());
        assert!(HostPattern::parse("a..b").is_err());
    }

    #[test]
    fn ip_networks() {
        let single = IpNet::parse("10.1.2.3").unwrap();
        assert!(single.contains("10.1.2.3".parse().unwrap()));
        assert!(!single.contains("10.1.2.4".parse().unwrap()));

        let private = IpNet::parse("10.0.0.0/8").unwrap();
        assert!(private.contains("10.255.0.1".parse().unwrap()));
        assert!(!private.contains("11.0.0.1".parse().unwrap()));
        assert!(private.contains("::ffff:10.2.3.4".parse().unwrap()), "IPv4 映射地址按 IPv4 比较");
        assert!(!private.contains("2001:db8::1".parse().unwrap()));

        let everything = IpNet::parse("0.0.0.0/0").unwrap();
        assert!(everything.contains("203.0.113.9".parse().unwrap()));

        let v6 = IpNet::parse("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:db8:ffff::1".parse().unwrap()));
        assert!(!v6.contains("2001:db9::1".parse().unwrap()));

        assert!(IpNet::parse("10.0.0.0/33").is_err());
        assert!(IpNet::parse("not-an-ip").is_err());
        assert!(IpNet::parse("10.0.0.0/x").is_err());
    }

    #[test]
    fn port_sets() {
        let ports = PortSet::parse("80, 443,8000-8100").unwrap();
        for port in [80, 443, 8000, 8050, 8100] {
            assert!(ports.contains(port), "{port}");
        }
        for port in [79, 444, 7999, 8101] {
            assert!(!ports.contains(port), "{port}");
        }
        assert!(PortSet::parse("").is_err());
        assert!(PortSet::parse("99999").is_err());
        assert!(PortSet::parse("90-80").is_err());
        assert!(PortSet::parse("http").is_err());
    }

    #[test]
    fn no_rule_means_ask_and_builtins_allow_dns() {
        let mut engine = RuleEngine::in_memory();
        let decision = engine.decide(&facts(CHROME, "93.184.216.34", 443, None), 1);
        assert_eq!(decision.verdict, Verdict::Ask);
        assert_eq!(decision.rule_id, None);
        assert!(!decision.host_sensitive);

        let mut dns = facts(r"C:\Windows\System32\svchost.exe", "8.8.8.8", 53, None);
        dns.protocol = Protocol::Udp;
        let decision = engine.decide(&dns, 1);
        assert_eq!(decision.verdict, Verdict::Allow);
        assert_eq!(decision.rule_id, Some(1));
        assert_eq!(engine.list()[0].hits, 1);
    }

    #[test]
    fn ordering_priority_then_specificity_then_block_first() {
        let mut engine = RuleEngine::in_memory();
        let allow_app = engine
            .save_rule(
                Rule {
                    app_path: Some(CHROME.into()),
                    ..rule("放行 Chrome", RuleAction::Allow)
                },
                0,
            )
            .unwrap();
        let block_host = engine
            .save_rule(
                Rule {
                    app_path: Some(CHROME.into()),
                    remote_host: Some("*.tracker.example".into()),
                    ..rule("拦截跟踪域名", RuleAction::Block)
                },
                0,
            )
            .unwrap();

        // 更具体的规则先匹配。
        let decision = engine.decide(&facts(CHROME, "1.2.3.4", 443, Some("a.tracker.example")), 1);
        assert_eq!((decision.verdict, decision.rule_id), (Verdict::Block, Some(block_host.id)));
        assert!(decision.host_sensitive);

        // 同一个地址换个域名（或不知道域名）结果不同，所以这类决定不能按地址缓存。
        let decision = engine.decide(&facts(CHROME, "1.2.3.4", 443, Some("www.example.org")), 1);
        assert_eq!((decision.verdict, decision.rule_id), (Verdict::Allow, Some(allow_app.id)));
        assert!(decision.host_sensitive);
        let decision = engine.decide(&facts(CHROME, "1.2.3.4", 443, None), 1);
        assert_eq!(decision.verdict, Verdict::Allow);

        // 别的程序不受带域名的规则影响。
        let decision = engine.decide(&facts(r"C:\other.exe", "1.2.3.4", 443, Some("a.tracker.example")), 1);
        assert_eq!(decision.verdict, Verdict::Ask);
        assert!(!decision.host_sensitive);

        // 优先级压过具体程度。
        let allow_all = engine
            .save_rule(
                Rule {
                    priority: 10,
                    ..rule("全部放行", RuleAction::Allow)
                },
                0,
            )
            .unwrap();
        let decision = engine.decide(&facts(CHROME, "1.2.3.4", 443, Some("a.tracker.example")), 1);
        assert_eq!(decision.rule_id, Some(allow_all.id));

        // 其他都相同时拒绝优先。
        let block_all = engine
            .save_rule(
                Rule {
                    priority: 10,
                    ..rule("全部拦截", RuleAction::Block)
                },
                0,
            )
            .unwrap();
        let decision = engine.decide(&facts(CHROME, "1.2.3.4", 443, None), 1);
        assert_eq!((decision.verdict, decision.rule_id), (Verdict::Block, Some(block_all.id)));
    }

    #[test]
    fn identity_rules_make_nearby_path_decisions_uncacheable() {
        let mut engine = RuleEngine::in_memory();
        let allow_path = engine
            .save_rule(
                Rule {
                    app_path: Some(CHROME.into()),
                    ..rule("放行路径", RuleAction::Allow)
                },
                0,
            )
            .unwrap();
        engine
            .save_rule(
                Rule {
                    app_path: Some(CHROME.into()),
                    sha256: Some("cd".repeat(32)),
                    ..rule("只放行特定哈希", RuleAction::Block)
                },
                0,
            )
            .unwrap();

        let hash = "ab".repeat(32);
        let mut current = facts(CHROME, "1.2.3.4", 443, None);
        current.sha256 = Some(&hash);
        let decision = engine.peek(&current, 1);
        assert_eq!(decision.rule_id, Some(allow_path.id));
        assert!(
            decision.identity_sensitive,
            "同路径换二进制后哈希规则可能突然命中，不能按路径缓存"
        );
    }

    #[test]
    fn conditions_all_have_to_hold() {
        let mut engine = RuleEngine::in_memory();
        let saved = engine
            .save_rule(
                Rule {
                    publisher: Some("Example Corp".into()),
                    sha256: Some("AB".repeat(32)),
                    direction: Some(Direction::Outbound),
                    protocol: Some(Protocol::Tcp),
                    remote_ip: Some("203.0.113.0/24".into()),
                    remote_ports: Some("443".into()),
                    ..rule("全条件", RuleAction::Allow)
                },
                0,
            )
            .unwrap();
        assert_eq!(saved.sha256.as_deref(), Some("ab".repeat(32).as_str()), "哈希规范化成小写");
        assert!(engine.needs_sha256());

        let hash = "ab".repeat(32);
        let mut matching = facts(CHROME, "203.0.113.7", 443, None);
        matching.publisher = Some("EXAMPLE corp");
        matching.sha256 = Some(&hash);
        let decision = engine.peek(&matching, 1);
        assert_eq!(decision.rule_id, Some(saved.id));
        assert!(decision.identity_sensitive, "依赖哈希/签名者的决定不能按路径缓存");

        let mut wrong = matching.clone();
        wrong.publisher = None;
        assert_eq!(engine.peek(&wrong, 1).rule_id, None, "没有有效签名就不匹配签名者条件");

        let mut wrong = matching.clone();
        wrong.sha256 = None;
        assert_eq!(engine.peek(&wrong, 1).rule_id, None);

        let mut wrong = matching.clone();
        wrong.direction = Direction::Inbound;
        assert_eq!(engine.peek(&wrong, 1).rule_id, None);

        let mut wrong = matching.clone();
        wrong.protocol = Protocol::Udp;
        assert_eq!(engine.peek(&wrong, 1).rule_id, None);

        let mut wrong = matching.clone();
        wrong.remote_ip = "203.0.114.7".parse().unwrap();
        assert_eq!(engine.peek(&wrong, 1).rule_id, None);

        let mut wrong = matching.clone();
        wrong.remote_port = 80;
        assert_eq!(engine.peek(&wrong, 1).rule_id, None);
    }

    #[test]
    fn disabled_and_expired_rules_do_not_apply() {
        let mut engine = RuleEngine::in_memory();
        let timed = engine
            .save_rule(
                Rule {
                    app_path: Some(CHROME.into()),
                    expires_at: Some(1_000),
                    ..rule("临时放行", RuleAction::Allow)
                },
                0,
            )
            .unwrap();
        let probe = facts(CHROME, "1.2.3.4", 443, None);
        assert_eq!(engine.peek(&probe, 999).verdict, Verdict::Allow);
        assert_eq!(engine.peek(&probe, 1_000).verdict, Verdict::Ask, "到期的那一刻就不再生效");

        assert!(!engine.expire(999));
        assert!(engine.expire(1_000));
        assert!(engine.list().iter().all(|rule| rule.id != timed.id));

        let permanent = engine
            .save_rule(
                Rule {
                    app_path: Some(CHROME.into()),
                    ..rule("放行", RuleAction::Allow)
                },
                0,
            )
            .unwrap();
        assert_eq!(engine.peek(&probe, 5_000).verdict, Verdict::Allow);
        engine
            .save_rule(
                Rule {
                    enabled: false,
                    ..permanent.clone()
                },
                0,
            )
            .unwrap();
        assert_eq!(engine.peek(&probe, 5_000).verdict, Verdict::Ask);
    }

    #[test]
    fn ask_rules_carve_out_exceptions() {
        let mut engine = RuleEngine::in_memory();
        engine
            .save_rule(
                Rule {
                    app_path: Some(CHROME.into()),
                    ..rule("放行 Chrome", RuleAction::Allow)
                },
                0,
            )
            .unwrap();
        let ask = engine
            .save_rule(
                Rule {
                    app_path: Some(CHROME.into()),
                    remote_ports: Some("25".into()),
                    ..rule("发邮件要问", RuleAction::Ask)
                },
                0,
            )
            .unwrap();
        let decision = engine.decide(&facts(CHROME, "1.2.3.4", 25, None), 1);
        assert_eq!((decision.verdict, decision.rule_id), (Verdict::Ask, Some(ask.id)));
    }

    #[test]
    fn builtins_can_only_be_toggled() {
        let mut engine = RuleEngine::in_memory();
        assert_eq!(engine.delete(1), Err(RuleError::Builtin));

        let changed = engine
            .save_rule(
                Rule {
                    id: 1,
                    enabled: false,
                    name: "改名".into(),
                    action: RuleAction::Block,
                    remote_ports: Some("1-65535".into()),
                    ..Rule::default()
                },
                0,
            )
            .unwrap();
        assert!(!changed.enabled);
        assert!(changed.builtin);
        assert_eq!(changed.name, "DNS 查询");
        assert_eq!(changed.action, RuleAction::Allow);
        assert_eq!(changed.remote_ports.as_deref(), Some("53"));
    }

    #[test]
    fn invalid_rules_are_rejected_with_a_reason() {
        let mut engine = RuleEngine::in_memory();
        let invalid = [
            Rule {
                name: "  ".into(),
                ..rule("", RuleAction::Allow)
            },
            Rule {
                remote_ip: Some("300.1.1.1".into()),
                ..rule("坏地址", RuleAction::Allow)
            },
            Rule {
                remote_ports: Some("0-70000".into()),
                ..rule("坏端口", RuleAction::Allow)
            },
            Rule {
                remote_host: Some("bad host".into()),
                ..rule("坏域名", RuleAction::Allow)
            },
            Rule {
                sha256: Some("1234".into()),
                ..rule("坏哈希", RuleAction::Allow)
            },
        ];
        for candidate in invalid {
            let name = candidate.name.clone();
            assert!(
                matches!(engine.save_rule(candidate, 0), Err(RuleError::Invalid(_))),
                "{name}"
            );
        }
        assert_eq!(engine.list().len(), builtin_rules().len(), "被拒绝的规则不应留下痕迹");
        assert_eq!(
            engine.save_rule(Rule { id: 4242, ..rule("不存在", RuleAction::Allow) }, 0),
            Err(RuleError::NotFound)
        );
        assert_eq!(engine.delete(4242), Err(RuleError::NotFound));
    }

    #[test]
    fn persist_keeps_dirty_when_writing_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        let mut engine = RuleEngine::load(&path).unwrap();
        engine
            .save_rule(
                Rule {
                    app_path: Some(CHROME.into()),
                    ..rule("temp", RuleAction::Allow)
                },
                1,
            )
            .unwrap();
        // 把目标路径变成一个目录，原子写入必然失败。
        std::fs::create_dir_all(&path).unwrap();
        assert!(engine.persist().is_err());
        // 清掉挡路的目录后再试，应当还能写成功（dirty 没被清掉）。
        std::fs::remove_dir_all(&path).unwrap();
        engine.persist().unwrap();
        let reloaded = RuleEngine::load(&path).unwrap();
        assert!(reloaded.list().iter().any(|rule| rule.name == "temp"));
    }

    #[test]
    fn persistence_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");

        let mut engine = RuleEngine::load(&path).unwrap();
        let kept = engine
            .save_rule(
                Rule {
                    app_path: Some(CHROME.into()),
                    remote_host: Some("*.Example.com".into()),
                    ..rule("永久", RuleAction::Block)
                },
                42,
            )
            .unwrap();
        engine
            .save_rule(
                Rule {
                    session_only: true,
                    ..rule("本次运行", RuleAction::Allow)
                },
                42,
            )
            .unwrap();
        engine.save_rule(Rule { id: 2, enabled: false, ..Rule::default() }, 42).unwrap();
        engine.decide(&facts(CHROME, "1.2.3.4", 443, Some("www.example.com")), 77);
        engine.persist().unwrap();

        let reloaded = RuleEngine::load(&path).unwrap();
        let rules = reloaded.list();
        assert_eq!(rules.len(), builtin_rules().len() + 1, "只在本次运行有效的规则不落盘");
        let restored = rules.iter().find(|rule| rule.id == kept.id).unwrap();
        assert_eq!(restored.remote_host.as_deref(), Some("*.example.com"));
        assert_eq!(restored.created_at, 42);
        assert_eq!(restored.hits, 1);
        assert_eq!(restored.last_hit_at, Some(77));
        assert!(!rules.iter().find(|rule| rule.id == 2).unwrap().enabled, "内置规则的停用状态要保留");

        // 编号不重复使用（包括没落盘的那条用掉的编号）。
        let mut reloaded = reloaded;
        let next = reloaded.save_rule(rule("新的", RuleAction::Allow), 0).unwrap();
        assert!(next.id > kept.id + 1);
    }
}
