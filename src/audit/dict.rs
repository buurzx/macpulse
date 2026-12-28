use crate::model::{AuditEntry, Lang};

struct Tool {
    names: &'static [&'static str],
    ru: &'static str,
    en: &'static str,
}

macro_rules! tools {
    ($($names:expr => $ru:literal, $en:literal;)*) => {
        &[$(Tool { names: &$names, ru: $ru, en: $en }),*]
    };
}

static TOOLS: &[Tool] = tools! {
    ["wireguard-go", "wireguard"] => "Реализация VPN WireGuard на Go.", "Go implementation of the WireGuard VPN.";
    ["sing-box"] => "Прокси-клиент с поддержкой нескольких протоколов.", "Multi-protocol proxy client.";
    ["orbstack"] => "Среда для Linux и контейнеров на macOS.", "Linux and container runtime for macOS.";
    ["orca"] => "Инструмент Orca для работы с кодом и агентами ИИ.", "Orca workspace for coding with AI agents.";
    ["dia"] => "Браузер Dia со встроенным ИИ-помощником.", "Dia browser with a built-in AI assistant.";
    ["telegram"] => "Мессенджер Telegram для чатов и звонков.", "Telegram messenger for chats and calls.";
    ["cloudflared"] => "Клиент туннелей Cloudflare для доступа к сервисам.", "Client for exposing services through Cloudflare Tunnel.";
    ["cloudflare.warp", "cloudflare warp", "warp-svc"] => "Клиент Cloudflare WARP для защищённого сетевого подключения.", "Cloudflare WARP client for secure network connectivity.";
    ["cisco", "cisco.vpnagentd", "vpnagentd", "anyconnect"] => "Компонент корпоративного VPN Cisco Secure Client.", "Component of the Cisco Secure Client corporate VPN.";
    ["openvpn", "openvpnd", "openvpn connect"] => "Клиент или сервер VPN по протоколу OpenVPN.", "Client or server for the OpenVPN protocol.";
    ["tunnelblick", "tunnelblickd"] => "Клиент OpenVPN для macOS.", "OpenVPN client for macOS.";
    ["python", "python3"] => "Интерпретатор языка Python.", "Python language interpreter.";
    ["node", "nodejs"] => "Среда выполнения JavaScript Node.js.", "Node.js JavaScript runtime.";
    ["adb"] => "Инструмент отладки и управления Android-устройствами.", "Tool for debugging and managing Android devices.";
    ["postgres", "postgresql"] => "Сервер базы данных PostgreSQL.", "PostgreSQL database server.";
    ["redis", "redis-server"] => "Хранилище Redis, работающее в оперативной памяти.", "Redis in-memory data store.";
    ["docker", "docker desktop"] => "Инструмент для работы с контейнерами Docker.", "Tool for building and running Docker containers.";
    ["tailscale", "tailscaled"] => "Клиент частной сети Tailscale на базе WireGuard.", "Client for the WireGuard-based Tailscale private network.";
    ["ssh", "sshd"] => "Средство защищённого удалённого доступа по SSH.", "Tool for secure remote access over SSH.";
    ["ollama"] => "Среда для локального запуска языковых моделей.", "Runtime for running language models locally.";
    ["nginx"] => "Веб-сервер и обратный прокси Nginx.", "Nginx web server and reverse proxy.";
    ["caddy"] => "Веб-сервер Caddy с автоматической настройкой HTTPS.", "Caddy web server with automatic HTTPS.";
    ["brew", "homebrew"] => "Менеджер пакетов Homebrew.", "Homebrew package manager.";
    ["iterm", "iterm2"] => "Эмулятор терминала iTerm2.", "iTerm2 terminal emulator.";
    ["handy"] => "Приложение для локальной диктовки и распознавания речи.", "App for local dictation and speech recognition.";
    ["flow-cockpit"] => "Панель управления рабочими процессами Flow Cockpit.", "Flow Cockpit dashboard for managing workflows.";
    ["cursor"] => "Редактор кода Cursor со встроенным ИИ.", "Cursor code editor with built-in AI assistance.";
    ["raycast"] => "Панель запуска приложений и команд Raycast.", "Raycast launcher for apps and commands.";
    ["1password"] => "Менеджер паролей 1Password.", "1Password password manager.";
    ["dropbox"] => "Клиент синхронизации файлов Dropbox.", "Dropbox file sync client.";
    ["spotify"] => "Приложение Spotify для музыки и подкастов.", "Spotify app for music and podcasts.";
    ["slack"] => "Приложение Slack для командного общения.", "Slack app for team communication.";
    ["discord"] => "Приложение Discord для текстовых и голосовых чатов.", "Discord app for text and voice chat.";
    ["zoom", "zoom.us"] => "Приложение Zoom для видеовстреч.", "Zoom video meeting app.";
    ["chrome", "google chrome"] => "Браузер Google Chrome.", "Google Chrome web browser.";
    ["firefox"] => "Браузер Mozilla Firefox.", "Mozilla Firefox web browser.";
    ["arc"] => "Браузер Arc с рабочими пространствами для вкладок.", "Arc browser with tab workspaces.";
    ["syncthing"] => "Синхронизация файлов напрямую между устройствами.", "Peer-to-peer file synchronization tool.";
    ["mysql", "mysqld"] => "Клиент или сервер базы данных MySQL.", "MySQL database client or server.";
    ["mongod", "mongodb"] => "Сервер документной базы данных MongoDB.", "MongoDB document database server.";
    ["minio"] => "Сервер объектного хранилища, совместимого с S3.", "S3-compatible object storage server.";
    ["traefik"] => "Обратный прокси и балансировщик нагрузки Traefik.", "Traefik reverse proxy and load balancer.";
    ["xray"] => "Прокси-платформа Xray с поддержкой нескольких протоколов.", "Xray multi-protocol proxy platform.";
    ["tor"] => "Клиент сети Tor для анонимизации трафика.", "Tor client for anonymizing network traffic.";
    ["code", "visual studio code", "vscode"] => "Редактор кода Visual Studio Code.", "Visual Studio Code editor.";
    ["rust-analyzer"] => "Языковой сервер Rust для редакторов кода.", "Rust language server for code editors.";
    ["wg"] => "Утилита настройки интерфейсов WireGuard.", "Command-line tool for configuring WireGuard interfaces.";
    ["warp", "warpterminal"] => "Приложение терминала Warp.", "Warp terminal app.";
    ["dockerd"] => "Демон Docker, управляющий контейнерами.", "Docker daemon that manages containers.";
    ["lima", "limactl"] => "Инструмент запуска виртуальных машин Linux на macOS.", "Tool for running Linux virtual machines on macOS.";
};

pub(super) fn aliases(name: &str) -> Option<&'static [&'static str]> {
    by_name(name).map(|tool| tool.names)
}

fn by_name(name: &str) -> Option<&'static Tool> {
    TOOLS
        .iter()
        .find(|tool| tool.names.iter().any(|key| key.eq_ignore_ascii_case(name)))
}

pub fn lookup_description(entry: &AuditEntry, lang: Lang) -> Option<&'static str> {
    let basename = entry.binary.rsplit('/').next().unwrap_or_default();
    let tool = by_name(&entry.name)
        .or_else(|| by_name(basename))
        .or_else(|| {
            entry.autostart.iter().find_map(|item| {
                // Try the full label and then each dotted suffix, preferring earlier components.
                let label = item.label.as_str();
                std::iter::once(label)
                    .chain(label.match_indices('.').map(|(i, _)| &label[i + 1..]))
                    .find_map(|suffix| {
                        TOOLS.iter().find(|tool| {
                            tool.names.iter().any(|key| {
                                suffix
                                    .get(..key.len())
                                    .is_some_and(|s| s.eq_ignore_ascii_case(key))
                                    && matches!(suffix.as_bytes().get(key.len()), None | Some(b'.'))
                            })
                        })
                    })
            })
        })?;
    Some(match lang {
        Lang::Ru => tool.ru,
        Lang::En => tool.en,
    })
}
