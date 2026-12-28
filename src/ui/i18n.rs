use crate::model::Lang;

macro_rules! translations {
    ($($field:ident: $ru:literal, $en:literal;)*) => {
        #[derive(Debug, Clone, Copy)]
        pub struct Labels { $(pub $field: &'static str,)* }
        pub fn labels(lang: Lang) -> Labels {
            match lang { Lang::Ru => Labels { $($field: $ru,)* }, Lang::En => Labels { $($field: $en,)* } }
        }
    };
}
translations! {
    apple_hidden: "Скрыто системных служб Apple:", "Apple system items hidden:"; apple_shown: "Показано системных служб Apple:", "Apple system items shown:";
    shown: "Показано", "Shown"; refresh: "Обновление", "Refresh"; pause: "Пауза", "Pause"; resume: "Продолжить", "Resume";
    deep_scan: "🔒 Сканирование (админ)", "🔒 Deep Scan (Admin)"; deep_active: "🔓 Сканирование: вкл.", "🔓 Deep Scan: ON";
    net_title: "СЕТЬ И ТРАФИК", "NET & TRAFFIC"; session: "Сессия", "Session"; user_mode: "без root (nettop)", "user-space (nettop)"; root_mode: "с правами root", "root access";
    hygiene_title: "НАГРУЗКА И АУДИТ", "NON-SYSTEM & HYGIENE"; hygiene_sub: "Без служб Apple", "Apple noise filtered";
    cpu_non_system: "CPU несистемные", "Non-system CPU"; ram_non_system: "RAM несистемные", "Non-system RAM"; external_ports: "Внешние порты (*)", "External ports (*)"; open: "открыто", "open";
    unknown: "Новые / ?", "New / ?"; orphan: "Хвосты", "Orphans"; ports: "Порты", "Ports"; autostart_short: "Автозап.", "Startup";
    all: "Все", "All"; listen: "Порты LISTEN", "Listening ports"; autostart: "Автозапуск", "Autostart"; leftovers: "Мусор / Хвосты", "Leftovers / Orphans";
    search: "фильтр: порт, имя, plist…", "filter: port, name, plist…"; hidden_matches: "Есть совпадения среди скрытых служб Apple", "Hidden Apple items match";
    table_title: "ПРОЦЕССЫ · ПОРТЫ · ДЕМОНЫ", "PROCESSES · PORTS · DAEMONS"; sort: "сортировка", "sort";
    process: "Процесс / Источник", "Process / Source"; port: "Порт / Сеть", "Port / Network"; traffic: "Трафик ↓/↑", "Traffic ↓/↑"; cpu: "CPU", "CPU"; ram: "RAM", "RAM";
    inspector: "ИНСПЕКТОР", "INSPECTOR"; no_selection: "Ничего не выбрано", "Nothing selected"; user_note: "Заметка", "User note";
    running: "Работает", "Running"; stopped: "Не запущен", "Stopped"; starts_automatically: "В автозапуске", "Autostart"; manual_start: "Запущен вручную", "Manual";
    trusted: "Свой", "Trusted"; new: "Новый / ?", "New / ?"; orphan_badge: "Хвост", "Orphan"; root: "Root-демон", "Root daemon"; apple: "Apple", "Apple"; stopped_badge: "Остановлен", "Stopped";
    binary: "Бинарник", "Binary"; signer: "Подпись", "Signer"; none: "Нет", "None"; not_listening: "Не слушает", "Not listening"; process_traffic: "Трафик процесса", "Process traffic";
    locked_root: "Сокеты и трафик root скрыты", "Root sockets and traffic are hidden"; enable_deep_scan: "Глубокое сканирование", "Deep Scan";
    unsigned: "Не подписан", "Unsigned"; deep_scan_required: "🔒 Требуется глубокое сканирование", "🔒 Requires Deep Scan";
    traffic_hidden: "🔒 Скрыт", "🔒 Hidden"; save_note: "Сохранить", "Save";
    stop: "Остановить", "Stop"; remove_autostart: "Убрать автозапуск", "Remove autostart"; login_items: "Объекты входа", "Login Items"; finder: "Finder", "Finder";
    trust: "Пометить «Свой»", "Mark Trusted"; untrust: "Снять пометку «Свой»", "Remove trust";
    confirm_stop: "Остановить выбранный процесс?", "Stop the selected process?";
    confirm_remove: "Убрать из автозапуска и перенести plist в карантин?", "Remove autostart and quarantine the plist?";
    cancel: "Отмена", "Cancel"; execute: "Выполнить", "Execute";
    key_select: "↑↓ выбор", "↑↓ select"; key_search: "/ поиск", "/ search"; key_stop: "K остановить", "K stop"; key_autostart: "A убрать автозапуск", "A remove autostart";
    key_trust: "T пометить «Свой»", "T trust"; key_deep_scan: "D сканирование", "D deep scan"; key_system: "S службы Apple", "S Apple items";
    key_refresh: "R обновить", "R refresh"; key_language: "L язык", "L language"; footer_hint: "Выберите строку для просмотра", "Select a row to inspect";
}
#[rustfmt::skip]
pub(super) fn positive(value: f64) -> f64 {
    if value.is_finite() && value > 0.0 { value } else { 0.0 }
}
#[rustfmt::skip]
pub fn fmt_rate(kbps: f64) -> String {
    let rate = positive(kbps);
    if rate == 0.0 { "0 B/s".into() } else { units(rate, &["KB/s", "MB/s", "GB/s"], 2, " ") }
}
#[rustfmt::skip]
pub fn fmt_compact_rate(rx: f64, tx: f64) -> String {
    let (rx, tx) = (positive(rx), positive(tx));
    let compact = |rate| units(rate, &["K", "M", "G"], 1, "");
    if rx == 0.0 && tx == 0.0 { "—".into() } else { format!("↓{} ↑{}", compact(rx), compact(tx)) }
}

pub fn fmt_bytes(bytes: u64) -> String {
    units(
        bytes as f64,
        &["B", "KB", "MB", "GB", "TB", "PB", "EB"],
        1,
        " ",
    )
}

fn units(mut value: f64, units: &[&str], decimals: usize, gap: &str) -> String {
    let mut index = 0;
    while value >= 1024.0 && index + 1 < units.len() {
        value /= 1024.0;
        index += 1;
    }
    let precision = if index == 0 { 0 } else { decimals };
    format!("{value:.precision$}{gap}{}", units[index])
}
