use arsenal_core::generate::*;

#[test]
fn password_has_every_set() {
    for _ in 0..200 {
        let p = password(&PasswordOptions { length: 8, ..Default::default() }).unwrap();
        assert_eq!(p.chars().count(), 8);
        assert!(p.chars().any(|c| c.is_ascii_lowercase()) && p.chars().any(|c| c.is_ascii_uppercase()));
        assert!(p.chars().any(|c| c.is_ascii_digit()) && p.chars().any(|c| c.is_ascii_punctuation()));
    }
    assert!(password(&PasswordOptions { length: 4, ..Default::default() }).is_err());
}

#[test]
fn tokens_and_phrases() {
    assert_eq!(token(32).unwrap().len(), 43);
    assert_ne!(*token(32).unwrap(), *token(32).unwrap());
    let (p, bits) = passphrase(5, "-").unwrap();
    assert_eq!(p.split('-').count(), 5);
    assert!(bits > 90.0);
}
