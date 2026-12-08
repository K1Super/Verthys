/*
 * gateway/policy_parse.rs — policy.toml 解析器（build.rs 与运行时共用）
 *
 * 单一解析实现，禁止 build.rs 与运行时各写一套：
 *   - build.rs include! 后做构建期校验（字段枚举、降级不变式、ACL 集合一致）
 *   - policy.rs include! 后把原始字符串映射为强类型策略表
 *
 * 约束：仅依赖 std；只解析本仓库固定的扁平 [[command]] schema，不实现通用 TOML。
 */

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawQuota {
    pub kind: String,
    pub unit: String,
    pub amount: u64,
    pub scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawArgs {
    pub path: Option<String>,
    pub stream_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawCommandPolicy {
    pub name: String,
    pub class: String,
    pub grant: String,
    pub confirm: bool,
    pub confirm_when: Option<String>,
    pub confirm_action: Option<String>,
    pub confirm_detail: Option<String>,
    pub reduces_protection: bool,
    pub allowed_when_locked: bool,
    pub quota: Option<RawQuota>,
    pub args: Option<RawArgs>,
}

#[derive(Default)]
struct Builder {
    name: Option<String>,
    class: Option<String>,
    grant: Option<String>,
    confirm: Option<bool>,
    confirm_when: Option<String>,
    confirm_action: Option<String>,
    confirm_detail: Option<String>,
    reduces_protection: Option<bool>,
    allowed_when_locked: Option<bool>,
    quota: Option<RawQuota>,
    args: Option<RawArgs>,
}

impl Builder {
    fn finish(self, start_line: usize) -> Result<RawCommandPolicy, String> {
        let name = self
            .name
            .ok_or_else(|| format!("第 {start_line} 行的 [[command]] 缺少 name"))?;
        let class = self
            .class
            .ok_or_else(|| format!("命令 {name} 缺少 class"))?;
        let grant = self
            .grant
            .ok_or_else(|| format!("命令 {name} 缺少 grant"))?;
        let confirm = self
            .confirm
            .ok_or_else(|| format!("命令 {name} 缺少 confirm"))?;
        let reduces_protection = self
            .reduces_protection
            .ok_or_else(|| format!("命令 {name} 缺少 reduces_protection"))?;
        Ok(RawCommandPolicy {
            name,
            class,
            grant,
            confirm,
            confirm_when: self.confirm_when,
            confirm_action: self.confirm_action,
            confirm_detail: self.confirm_detail,
            reduces_protection,
            allowed_when_locked: self.allowed_when_locked.unwrap_or(false),
            quota: self.quota,
            args: self.args,
        })
    }
}

fn parse_quoted(raw: &str, key: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || !trimmed.starts_with('"') || !trimmed.ends_with('"') {
        return Err(format!("{key} 需要双引号字符串: {trimmed}"));
    }
    Ok(trimmed[1..trimmed.len() - 1].to_string())
}

fn parse_bool(raw: &str, key: &str) -> Result<bool, String> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!("{key} 需要布尔值: {other}")),
    }
}

fn parse_inline_pairs(raw: &str, key: &str) -> Result<Vec<(String, String)>, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err(format!("{key} 需要内联表: {trimmed}"));
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut pairs = Vec::new();
    for part in inner.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (name, value) = part
            .split_once('=')
            .ok_or_else(|| format!("{key} 内联表条目缺少 '=': {part}"))?;
        let name = name.trim().to_string();
        let value = value.trim();
        let value = if value.starts_with('"') && value.ends_with('"') && value.len() >= 2 {
            value[1..value.len() - 1].to_string()
        } else {
            value.to_string()
        };
        pairs.push((name, value));
    }
    Ok(pairs)
}

fn parse_quota(raw: &str) -> Result<RawQuota, String> {
    let pairs = parse_inline_pairs(raw, "quota")?;
    let mut kind = None;
    let mut unit = None;
    let mut amount = None;
    let mut scope = None;
    for (name, value) in pairs {
        match name.as_str() {
            "kind" => kind = Some(value),
            "unit" => unit = Some(value),
            "amount" => {
                amount = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| format!("quota.amount 不是整数: {value}"))?,
                )
            }
            "scope" => scope = Some(value),
            other => return Err(format!("quota 未知字段: {other}")),
        }
    }
    Ok(RawQuota {
        kind: kind.ok_or_else(|| "quota 缺少 kind".to_string())?,
        unit: unit.ok_or_else(|| "quota 缺少 unit".to_string())?,
        amount: amount.ok_or_else(|| "quota 缺少 amount".to_string())?,
        scope: scope.ok_or_else(|| "quota 缺少 scope".to_string())?,
    })
}

fn parse_args(raw: &str) -> Result<RawArgs, String> {
    let pairs = parse_inline_pairs(raw, "args")?;
    let mut args = RawArgs::default();
    for (name, value) in pairs {
        match name.as_str() {
            "path" => args.path = Some(value),
            "stream_id" => args.stream_id = Some(value),
            other => return Err(format!("args 未知字段: {other}")),
        }
    }
    Ok(args)
}

pub fn parse_policy_toml(text: &str) -> Result<Vec<RawCommandPolicy>, String> {
    let mut entries = Vec::new();
    let mut builder: Option<Builder> = None;
    let mut start_line = 0usize;

    for (index, raw) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[command]]" {
            if let Some(pending) = builder.take() {
                entries.push(pending.finish(start_line)?);
            }
            builder = Some(Builder::default());
            start_line = line_no;
            continue;
        }
        let current = builder
            .as_mut()
            .ok_or_else(|| format!("第 {line_no} 行位于 [[command]] 之前: {line}"))?;
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("第 {line_no} 行缺少 '=': {line}"))?;
        let key = key.trim();
        let value = value.trim();
        match key {
            "name" => current.name = Some(parse_quoted(value, key)?),
            "class" => current.class = Some(parse_quoted(value, key)?),
            "grant" => current.grant = Some(parse_quoted(value, key)?),
            "confirm" => current.confirm = Some(parse_bool(value, key)?),
            "confirm_when" => current.confirm_when = Some(parse_quoted(value, key)?),
            "confirm_action" => current.confirm_action = Some(parse_quoted(value, key)?),
            "confirm_detail" => current.confirm_detail = Some(parse_quoted(value, key)?),
            "reduces_protection" => current.reduces_protection = Some(parse_bool(value, key)?),
            "allowed_when_locked" => current.allowed_when_locked = Some(parse_bool(value, key)?),
            "quota" => current.quota = Some(parse_quota(value)?),
            "args" => current.args = Some(parse_args(value)?),
            other => return Err(format!("第 {line_no} 行未知字段: {other}")),
        }
    }

    if let Some(pending) = builder.take() {
        entries.push(pending.finish(start_line)?);
    }
    Ok(entries)
}
