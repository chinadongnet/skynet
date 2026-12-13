//! 明文记录的全文索引。
//!
//! 索引里只有两样东西：记录编号，以及由 URL、头和正文拼成的可检索文本
//! （文本本身不保存，只保存倒排）。检索得到编号，再回数据库取记录。

use std::path::Path;

use anyhow::{Context, Result};
use parking_lot::Mutex;
use tantivy::collector::TopDocs;
use tantivy::directory::MmapDirectory;
use tantivy::query::{EnableScoring, BooleanQuery, Occur, PhraseQuery, Query, TermQuery};
use tantivy::schema::{
    Field, IndexRecordOption, Schema, TextFieldIndexing, TextOptions, FAST, INDEXED, STORED,
};
use tantivy::tokenizer::{Token, TokenStream, Tokenizer};
use tantivy::{doc, Index, IndexReader, IndexWriter, Order, ReloadPolicy, Term};

const TOKENIZER_NAME: &str = "skynet_mixed";

/// 超过这个长度的词不建索引：它们基本是 Base64、哈希之类，没人会去搜，却很占空间。
const MAX_TOKEN_CHARS: usize = 64;

/// 写入器的内存预算。
const WRITER_MEMORY_BYTES: usize = 64 * 1024 * 1024;

/// 把文本切成检索用的词。
///
/// - 连续的字母和数字（任何文字，CJK 除外）是一个词，转成小写
/// - 每个 CJK 字符（汉字、假名、谚文）单独成词，这样不依赖分词词典也能搜中文：
///   搜"登录失败"会变成四个相邻单字的短语查询
/// - 其余字符都是分隔符
///
/// 返回 `(词, 起始字节偏移, 结束字节偏移)`。
pub fn tokenize(text: &str) -> Vec<(String, usize, usize)> {
    /// 正在积累的一个词。
    #[derive(Default)]
    struct Word {
        text: String,
        start: usize,
        chars: usize,
    }

    impl Word {
        fn finish(&mut self, end: usize, tokens: &mut Vec<(String, usize, usize)>) {
            if self.chars > 0 && self.chars <= MAX_TOKEN_CHARS {
                tokens.push((std::mem::take(&mut self.text), self.start, end));
            }
            self.text.clear();
            self.chars = 0;
        }
    }

    let mut tokens = Vec::new();
    let mut word = Word::default();

    for (offset, ch) in text.char_indices() {
        if is_cjk(ch) {
            word.finish(offset, &mut tokens);
            tokens.push((ch.to_string(), offset, offset + ch.len_utf8()));
        } else if ch.is_alphanumeric() {
            if word.chars == 0 {
                word.start = offset;
            }
            word.text.extend(ch.to_lowercase());
            word.chars += 1;
        } else {
            word.finish(offset, &mut tokens);
        }
    }
    word.finish(text.len(), &mut tokens);
    tokens
}

fn is_cjk(ch: char) -> bool {
    matches!(ch as u32,
        0x3040..=0x30FF        // 平假名、片假名
        | 0x3400..=0x4DBF      // 扩展 A
        | 0x4E00..=0x9FFF      // 基本汉字
        | 0xAC00..=0xD7AF      // 谚文音节
        | 0xF900..=0xFAFF      // 兼容汉字
        | 0x20000..=0x323AF    // 扩展 B 及以后
    )
}

#[derive(Clone, Default)]
struct MixedTokenizer;

struct MixedTokenStream {
    tokens: std::vec::IntoIter<(String, usize, usize)>,
    position: usize,
    current: Token,
}

impl Tokenizer for MixedTokenizer {
    type TokenStream<'a> = MixedTokenStream;

    fn token_stream<'a>(&'a mut self, text: &'a str) -> MixedTokenStream {
        MixedTokenStream {
            tokens: tokenize(text).into_iter(),
            position: 0,
            current: Token::default(),
        }
    }
}

impl TokenStream for MixedTokenStream {
    fn advance(&mut self) -> bool {
        match self.tokens.next() {
            Some((text, from, to)) => {
                self.current = Token {
                    offset_from: from,
                    offset_to: to,
                    position: self.position,
                    text,
                    position_length: 1,
                };
                self.position += 1;
                true
            }
            None => false,
        }
    }

    fn token(&self) -> &Token {
        &self.current
    }

    fn token_mut(&mut self) -> &mut Token {
        &mut self.current
    }
}

pub struct TextIndex {
    writer: Mutex<IndexWriter>,
    reader: IndexReader,
    id: Field,
    text: Field,
    /// 有还没提交的增删。没有的时候 [`TextIndex::commit`] 什么都不做，可以放心地频繁调用。
    dirty: std::sync::atomic::AtomicBool,
}

impl TextIndex {
    pub fn open(dir: &Path) -> Result<TextIndex> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("无法创建索引目录 {}", dir.display()))?;

        let mut schema = Schema::builder();
        let id = schema.add_u64_field("id", INDEXED | STORED | FAST);
        let text = schema.add_text_field(
            "text",
            TextOptions::default().set_indexing_options(
                TextFieldIndexing::default()
                    .set_tokenizer(TOKENIZER_NAME)
                    .set_index_option(IndexRecordOption::WithFreqsAndPositions),
            ),
        );
        let schema = schema.build();

        let index = Index::open_or_create(MmapDirectory::open(dir)?, schema)
            .context("无法打开全文索引")?;
        index.tokenizers().register(TOKENIZER_NAME, MixedTokenizer);

        let writer = index.writer(WRITER_MEMORY_BYTES)?;
        let reader = index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()?;

        Ok(TextIndex {
            writer: Mutex::new(writer),
            reader,
            id,
            text,
            dirty: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// 加入一条记录。要调用 [`TextIndex::commit`] 之后才能被检索到。
    pub fn add(&self, id: u64, text: &str) -> Result<()> {
        self.writer
            .lock()
            .add_document(doc!(self.id => id, self.text => text))?;
        self.dirty.store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    pub fn delete(&self, ids: &[u64]) {
        if ids.is_empty() {
            return;
        }
        let writer = self.writer.lock();
        for &id in ids {
            writer.delete_term(Term::from_field_u64(self.id, id));
        }
        self.dirty.store(true, std::sync::atomic::Ordering::Release);
    }

    pub fn commit(&self) -> Result<()> {
        let mut writer = self.writer.lock();
        // 在持有写锁时清标记：之后的增删要么赶上这次提交，要么重新把标记置上。
        if !self.dirty.swap(false, std::sync::atomic::Ordering::AcqRel) {
            return Ok(());
        }
        if let Err(error) = writer.commit() {
            self.dirty.store(true, std::sync::atomic::Ordering::Release);
            return Err(error.into());
        }
        drop(writer);
        self.reader.reload()?;
        Ok(())
    }

    /// 已提交索引里最大的记录编号；空索引返回 0。
    pub fn max_id(&self) -> Result<u64> {
        use tantivy::query::AllQuery;
        let searcher = self.reader.searcher();
        let top = searcher.search(
            &AllQuery,
            &TopDocs::with_limit(1).order_by_u64_field("id", Order::Desc),
        )?;
        Ok(top.first().and_then(|(id, _)| *id).unwrap_or(0))
    }

    /// 已提交索引里的全部记录编号（用于启动时清掉库里已不存在的孤儿文档）。
    pub fn all_ids(&self) -> Result<Vec<u64>> {
        use tantivy::query::AllQuery;
        let searcher = self.reader.searcher();
        let limit = searcher.num_docs().max(1) as usize;
        let hits = searcher.search(
            &AllQuery,
            &TopDocs::with_limit(limit).order_by_u64_field("id", Order::Desc),
        )?;
        Ok(hits.into_iter().filter_map(|(id, _)| id).collect())
    }

    /// 把用户输入变成查询。空白分隔的各项之间是"与"；双引号里的内容作为一个短语。
    /// 一项被切成多个词时（`example.com`、中文）也按短语处理，即这些词必须相邻。
    ///
    /// 输入里没有任何可检索的词时返回 `None`。
    fn build_query(&self, input: &str) -> Option<Box<dyn Query>> {
        let mut clauses: Vec<(Occur, Box<dyn Query>)> = Vec::new();
        for item in split_query(input) {
            let terms: Vec<Term> = tokenize(&item)
                .into_iter()
                .map(|(word, _, _)| Term::from_field_text(self.text, &word))
                .collect();
            let query: Box<dyn Query> = match terms.len() {
                0 => continue,
                1 => Box::new(TermQuery::new(
                    terms.into_iter().next().expect("刚检查过长度"),
                    IndexRecordOption::Basic,
                )),
                _ => Box::new(PhraseQuery::new(terms)),
            };
            clauses.push((Occur::Must, query));
        }
        if clauses.is_empty() {
            None
        } else {
            Some(Box::new(BooleanQuery::new(clauses)))
        }
    }

    /// 在一个不可变的索引快照上顺序枚举有效文档。由调用方分批写入临时表，
    /// 无需按插入编号截断，也不需要随命中数分配一个巨大的 TopDocs 堆。
    pub fn visit_matches(&self, input: &str, mut visit: impl FnMut(u64) -> Result<()>) -> Result<()> {
        use tantivy::DocSet;
        let Some(query) = self.build_query(input) else { return Ok(()) };
        let searcher = self.reader.searcher();
        let weight = query.weight(EnableScoring::disabled_from_searcher(&searcher))?;
        for segment in searcher.segment_readers() {
            let ids = segment.fast_fields().u64("id")?;
            let mut matches = weight.scorer(segment, 1.0)?;
            while matches.doc() != tantivy::TERMINATED {
                let doc = matches.doc();
                if !segment.is_deleted(doc) {
                    visit(ids.first(doc).context("全文索引中的记录没有编号")?)?;
                }
                matches.advance();
            }
        }
        Ok(())
    }

    /// 检索，返回最多 `limit` 个匹配记录的编号，新的在前。
    ///
    /// 输入里没有可检索的词（例如只有标点）时返回空。
    #[cfg(test)]
    pub fn search(&self, input: &str, limit: usize) -> Result<Vec<u64>> {
        let Some(query) = self.build_query(input) else {
            return Ok(Vec::new());
        };
        let searcher = self.reader.searcher();
        // 编号随写入递增，按编号倒序就是新的在前；排序键本身就是要的结果。
        let collector = TopDocs::with_limit(limit.max(1)).order_by_u64_field("id", Order::Desc);
        let hits = searcher.search(&query, &collector)?;
        Ok(hits.into_iter().filter_map(|(id, _)| id).collect())
    }
}

/// 按空白切分，双引号里的内容保持为一项。没配对的引号一直管到结尾。
fn split_query(input: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for ch in input.chars() {
        match ch {
            '"' | '\u{201C}' | '\u{201D}' => {
                if !current.trim().is_empty() {
                    items.push(std::mem::take(&mut current));
                }
                current.clear();
                quoted = !quoted;
            }
            ch if ch.is_whitespace() && !quoted => {
                if !current.is_empty() {
                    items.push(std::mem::take(&mut current));
                }
            }
            ch => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        items.push(current);
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<String> {
        tokenize(text).into_iter().map(|(word, _, _)| word).collect()
    }

    #[test]
    fn tokenizer_splits_latin_words_and_cjk_characters() {
        assert_eq!(
            words("GET /api/v1/Users?id=42 HTTP/1.1"),
            ["get", "api", "v1", "users", "id", "42", "http", "1", "1"]
        );
        assert_eq!(words("登录失败: bad_password"), ["登", "录", "失", "败", "bad", "password"]);
        assert_eq!(words("abc中文def"), ["abc", "中", "文", "def"]);
        assert_eq!(words("Ünïcödé Ελληνικά"), ["ünïcödé", "ελληνικά"]);
        assert_eq!(words("  ...  "), Vec::<String>::new());
    }

    #[test]
    fn tokenizer_reports_byte_offsets() {
        let text = "a 中 bc";
        for (word, from, to) in tokenize(text) {
            assert_eq!(text[from..to].to_lowercase(), word);
        }
    }

    #[test]
    fn overlong_tokens_are_skipped() {
        let blob = "A".repeat(200);
        assert_eq!(words(&format!("before {blob} after")), ["before", "after"]);
        let edge = "b".repeat(MAX_TOKEN_CHARS);
        assert_eq!(words(&edge), [edge.clone()]);
    }

    #[test]
    fn query_splitting_respects_quotes() {
        assert_eq!(split_query("  foo   bar "), ["foo", "bar"]);
        assert_eq!(split_query(r#"foo "hello world" bar"#), ["foo", "hello world", "bar"]);
        assert_eq!(split_query(r#""unterminated phrase"#), ["unterminated phrase"]);
        assert_eq!(split_query("“中文 引号”"), ["中文 引号"]);
        assert!(split_query("   ").is_empty());
    }

    #[test]
    fn search_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let index = TextIndex::open(dir.path()).unwrap();
        index.add(1, "POST api.example.com /login 用户登录失败 password=hunter2").unwrap();
        index.add(2, "GET cdn.example.com /logo.png image").unwrap();
        index.add(3, "GET api.example.org /status 登录成功").unwrap();

        // 提交之前检索不到。
        assert!(index.search("example", 10).unwrap().is_empty());
        index.commit().unwrap();

        // 新的在前。
        assert_eq!(index.search("example", 10).unwrap(), [3, 2, 1]);
        assert_eq!(index.search("EXAMPLE", 10).unwrap(), [3, 2, 1]);
        // 多个词是"与"。
        assert_eq!(index.search("example get", 10).unwrap(), [3, 2]);
        // 带点的词按相邻短语匹配：example.org 不会匹配 example.com。
        assert_eq!(index.search("example.org", 10).unwrap(), [3]);
        assert_eq!(index.search("api.example.com", 10).unwrap(), [1]);
        // 中文：相邻单字短语。
        assert_eq!(index.search("登录", 10).unwrap(), [3, 1]);
        assert_eq!(index.search("登录失败", 10).unwrap(), [1]);
        assert!(index.search("录登", 10).unwrap().is_empty());
        // 引号短语。
        assert_eq!(index.search(r#""logo png""#, 10).unwrap(), [2]);
        assert!(index.search(r#""png logo""#, 10).unwrap().is_empty());
        // 只匹配整词。
        assert!(index.search("exam", 10).unwrap().is_empty());
        // 没有可检索的词。
        assert!(index.search("???", 10).unwrap().is_empty());
        // 上限。
        assert_eq!(index.search("example", 1).unwrap(), [3]);

        index.delete(&[2]);
        index.commit().unwrap();
        assert_eq!(index.search("example", 10).unwrap(), [3, 1]);
    }

    #[test]
    fn index_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        {
            let index = TextIndex::open(dir.path()).unwrap();
            index.add(7, "persistent needle").unwrap();
            index.commit().unwrap();
        }
        let index = TextIndex::open(dir.path()).unwrap();
        assert_eq!(index.search("needle", 10).unwrap(), [7]);
    }
}
