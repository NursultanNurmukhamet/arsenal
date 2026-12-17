//! Отвечает на запрос пароля ssh. В готовом приложении эту роль выполняет сам `arsenal`.
fn main() {
    if !arsenal_app::askpass::run_if_requested() {
        std::process::exit(1);
    }
}
