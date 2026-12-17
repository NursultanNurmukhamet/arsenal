//! Большие и намеренно неудобные файлы разбираются или отклоняются за разумное время.

use std::time::{Duration, Instant};

use arsenal_io::{Input, Source, parse};

fn repeat(n: usize, f: impl Fn(usize) -> String) -> String {
    (0..n).map(f).collect()
}

#[test]
fn hostile_sizes_finish() {
    let xml = |meta: &str, entries: &str| {
        format!("<KeePassFile><Meta><Binaries>{meta}</Binaries></Meta><Root><Group>{entries}</Group></Root></KeePassFile>")
    };
    // Имя, источник, файл и ожидаемое число элементов (None — отказ).
    let cases: Vec<(&str, Source, String, Option<usize>)> = vec![
        ("много Host", Source::SshDir, repeat(100_000, |n| format!("Host h{n}\n HostName x\n")), None),
        ("много имён в Host", Source::SshDir, format!("Host {}\n", repeat(100_000, |n| format!("h{n} "))), None),
        ("длинный шаблон", Source::SshDir, format!("Host a\nHost {}\n User x\n", "*a".repeat(50_000)), None),
        (
            "много шаблонов на много имён",
            Source::SshDir,
            repeat(3000, |n| format!("Host {}{n}\n", "a".repeat(200)))
                + &repeat(3000, |_| format!("Host {}b\n User x\n", "*a".repeat(20))),
            None,
        ),
        ("known_hosts", Source::KnownHosts, repeat(150_000, |n| format!("h{n} ssh-ed25519 AAAA\n")), Some(150_000)),
        (
            "глубокая цепочка групп",
            Source::Ansible,
            repeat(9000, |n| format!("[g{n}:children]\ng{}\n", n + 1)) + "[g9000]\na[1:9000]\n",
            None,
        ),
        ("незакрытые кавычки", Source::Dotenv, repeat(100_000, |n| format!("A{n}='x\n")), None),
        ("столбцы", Source::Csv, "a,".repeat(50_000) + "\n", None),
        (
            "вложения",
            Source::KeepassXml,
            xml(
                &repeat(60_000, |n| format!("<Binary ID=\"{n}\">AA==</Binary>")),
                &format!("<Entry>{}</Entry>", repeat(60_000, |n| format!("<Binary><Value Ref=\"{n}\"/></Binary>"))),
            ),
            Some(1),
        ),
        (
            "цепочка jump",
            Source::BitwardenJson,
            format!(
                "{{\"encrypted\":false,\"items\":[{}{{}}]}}",
                repeat(50_000, |n| format!(
                    "{{\"type\":1,\"name\":\"a\",\"id\":\"{n}\",\"fields\":[{{\"name\":\"arsenal.type\",\"value\":\"server\"}},{{\"name\":\"arsenal.jump\",\"value\":\"{}\"}}]}},",
                    n + 1
                ))
            ),
            Some(50_001),
        ),
    ];
    for (name, source, text, want) in cases {
        let at = Instant::now();
        let r = parse(source, &Input { bytes: text.as_bytes(), file_name: "f", password: None, mapping: None });
        let took = at.elapsed();
        assert_eq!(r.ok().map(|p| p.items.len()), want, "{name}");
        println!("{name}: {took:?}");
        assert!(took < Duration::from_secs(90), "{name}: {took:?}");
    }
}
