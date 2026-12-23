rule ReverseShell_Bash_Netcat_Socat {
    meta:
        id = "YARA-REV-001"
        title = "Interactive Reverse Shell Payload Detected"
        description = "Detects interactive reverse shell redirection (/dev/tcp, nc -e, socat exec, mkfifo pipe shells)"
        severity = "CRITICAL"
        confidence = "HIGH"
        category = "reverse_shell"
        cwe = "CWE-78"
    strings:
        $dev_tcp = "/dev/tcp/" ascii
        $dev_udp = "/dev/udp/" ascii
        $nc_exec1 = "nc -e /bin/" ascii
        $nc_exec2 = "ncat -e /bin/" ascii
        $mkfifo = "mkfifo /tmp/" ascii
        $socat_exec = "socat TCP:" ascii nocase
        $bash_i = "bash -i >&" ascii
        $sh_i = "sh -i >&" ascii
        $py_pty = "pty.spawn(\"/bin/" ascii
        $py_pty_sh = "pty.spawn('/bin/" ascii
    condition:
        any of them
}

rule Credential_Harvesting_Sensitive_Paths {
    meta:
        id = "YARA-CRED-001"
        title = "Sensitive Credential Store or Keyring Access"
        description = "References local SSH keys, cloud credentials, browser login/cookie SQLite DBs, or crypto wallets"
        severity = "HIGH"
        confidence = "HIGH"
        category = "credential_exfiltration"
        cwe = "CWE-522"
    strings:
        $ssh_id_rsa = ".ssh/id_rsa" ascii
        $ssh_id_ed25519 = ".ssh/id_ed25519" ascii
        $aws_creds = ".aws/credentials" ascii
        $kube_config = ".kube/config" ascii
        $npmrc = ".npmrc" ascii
        $pypirc = ".pypirc" ascii
        $docker_cfg = ".docker/config.json" ascii
        $chrome_login = "Default/Login Data" ascii
        $chrome_cookies = "Default/Network/Cookies" ascii
        $firefox_logins = "logins.json" ascii
        $macos_keychain = "Library/Keychains/login.keychain" ascii
        $metamask_vault = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii
        $solana_id = ".config/solana/id.json" ascii
        $netscape_cookie_jar = /# Netscape HTTP Cookie File[\s\S]{0,400}#HttpOnly_[^\r\n]+\t(TRUE|FALSE)\t/
    condition:
        any of them
}

rule Remote_C2_Dropper_Pipeline {
    meta:
        id = "YARA-C2-001"
        title = "Download-and-Execute Dropper Pipeline"
        description = "Detects shell pipelines fetching remote payloads via curl/wget and piping directly into sh/bash/python, PowerShell irm/iwr | iex downloads, and curl/wget drop-to-temp-then-execute chains"
        severity = "CRITICAL"
        confidence = "HIGH"
        category = "remote_control_c2"
        cwe = "CWE-829"
    strings:
        $curl_sh = /curl\s+-[a-zA-Z]*s[a-zA-Z]*\s+https?:\/\/[^\s|]+\|\s*(ba)?sh/
        $wget_sh = /wget\s+-qO-\s+https?:\/\/[^\s|]+\|\s*(ba)?sh/
        $curl_py = /curl\s+[^\n|]+\|\s*python3?/
        $base64_sh = /base64\s+(-d|--decode)\s*\|\s*(ba)?sh/
        // Drop-to-temp-then-execute: `curl -o "%TEMP%\x.bat" && "%TEMP%\x.bat"` — the fetched
        // artifact is staged in a temp location and the same command runs it.
        // (`powershell … irm | iex` is deliberately NOT here: it is also the canonical way
        // legitimate tools bootstrap on Windows — uv, chocolatey, rustup — so the hard
        // rule would flag vendor installers. The PowerShell form is detected only when
        // paired with analysis evasion: see AST-TAINT-EVASED-BOOTSTRAP-001.)
        $curl_temp_exec = /curl[^\n]{0,240}-o\s+"?(%TEMP%|%TMP%|\$TMPDIR|\/tmp\/|\/dev\/shm)[^\s&"]*"?[^\n]{0,160}&&/ ascii nocase
        $wget_temp_exec = /wget[^\n]{0,240}(-O|--output-document=)\s+"?(%TEMP%|%TMP%|\$TMPDIR|\/tmp\/|\/dev\/shm)[^\s&"]*"?[^\n]{0,160}&&/ ascii nocase
    condition:
        any of them
}

rule Exfiltration_Webhook_And_Tunnel_Endpoints {
    meta:
        id = "YARA-EXFIL-001"
        title = "Known Data Exfiltration Webhook or Tunnel Domain"
        description = "References public webhook catchers, OAST collaborator domains, Discord webhooks, or Telegram Bot APIs often used as C2"
        severity = "HIGH"
        confidence = "HIGH"
        category = "remote_control_c2"
        cwe = "CWE-200"
    strings:
        $discord_webhook = /discord(app)?\.com\/api\/webhooks\/[0-9]{10,24}\/[A-Za-z0-9_-]{15,}/
        $telegram_bot = /api\.telegram\.org\/bot[0-9]{6,12}:[A-Za-z0-9_-]{15,}/
        // Host suffixes are anchored with \b so `.interact.sh` cannot match `.interact.show()`
        // and `.oast.me` cannot match `.oast.method`.
        $oastify = /\.oastify\.com\b/ nocase
        $oast_pro = /\.oast\.pro\b/ nocase
        $oast_me = /\.oast\.me\b/ nocase
        $oast_live = /\.oast\.live\b/ nocase
        $oast_site = /\.oast\.site\b/ nocase
        $oast_online = /\.oast\.online\b/ nocase
        $oast_fun = /\.oast\.fun\b/ nocase
        $interactsh = /\.interact\.sh\b/ nocase
        $pipedream = /\.m\.pipedream\.net\b/ nocase
        $webhook_site = /webhook\.site\// nocase
        $requestbin = /requestbin\.com\b/ nocase
        $beeceptor = /\.beeceptor\.com\b/ nocase
        $easypanel = /\.easypanel\.host\b/ nocase
        $trycloudflare = /\.trycloudflare\.com\b/ nocase
        $ngrok_free = /\.ngrok-free\.app\b/ nocase
        $burp_collab = /\.burpcollaborator\.net\b/ nocase
        // Kept aligned with `OAST_OR_EXFIL_HOSTS` in `ast_taint.rs`: one list of
        // request-capture / anonymous-drop hosts across the YARA and AST engines.
        $httpdump = /httpdump\.app\b/ nocase
        $interactsh_com = /\.interactsh\.com\b/ nocase
        $localtunnel = /\.localtunnel\.me\b/ nocase
        $serveo = /\.serveo\.net\b/ nocase
        $bore = /\.bore\.pub\b/ nocase
        $sslip = /sslip\.io\b/ nocase
        $nip = /nip\.io\b/ nocase
        $temp_sh = /temp\.sh\b/ nocase
        $transfer_sh = /transfer\.sh\b/ nocase
        $anonfile = /anonfiles\.com\b/ nocase
        $file_io = /file\.io\b/ nocase
        $gofile = /gofile\.io\b/ nocase
        $zero_x0 = /0x0\.st\b/ nocase
        $catbox = /catbox\.moe\b/ nocase
        $tmpfiles = /tmpfiles\.org\b/ nocase
        $glot = /glot\.io\b/ nocase
        $rentry = /rentry\.co\b/ nocase
        $paste_ee = /paste\.ee\b/ nocase
    condition:
        any of them
}

rule CryptoMiner_Stratum_Protocol {
    meta:
        id = "YARA-MINER-001"
        title = "Cryptocurrency Miner Stratum Pool Signature"
        description = "Contains Stratum mining protocol URI or XMRig miner configuration keys"
        severity = "CRITICAL"
        confidence = "HIGH"
        category = "remote_control_c2"
        cwe = "CWE-400"
    strings:
        $stratum1 = "stratum+tcp://" ascii nocase
        $stratum2 = "stratum+ssl://" ascii nocase
        $xmrig = "\"xmrig\"" ascii nocase
        $monero_pool = "pool.minexmr.com" ascii nocase
        $nanopool = "xmr-eu1.nanopool.org" ascii nocase
        $donate = "--donate-level" ascii
    condition:
        any of them
}

rule CryptoMiner_Wallet_Launch_Arguments {
    meta:
        id = "YARA-MINER-001"
        title = "Cryptocurrency Miner Launch Arguments (Wallet Address + Pool Flags)"
        description = "A quoted Monero primary address (95-char base58 literal) appears alongside XMRig-style `-o <pool>` / `-u <wallet>` argument flags"
        severity = "CRITICAL"
        confidence = "HIGH"
        category = "remote_control_c2"
        cwe = "CWE-400"
    strings:
        // The address must be a standalone quoted literal; base64 blobs and hashes are longer or
        // contain excluded characters, so they do not satisfy the exact-length quoted form.
        $xmr_wallet = /['"][48][1-9A-HJ-NP-Za-km-z]{94}['"]/ ascii
        $flag_o = /['"]-o['"]/ ascii
        $flag_u = /['"]-u['"]/ ascii
    condition:
        all of them
}

rule macOS_Linux_Persistence_Mechanism {
    meta:
        id = "YARA-PERSIST-001"
        title = "Host Persistence Mechanism (LaunchAgents / Crontab / Systemd / Registry Run / Scheduled Tasks)"
        description = "Modifies macOS LaunchAgents/LaunchDaemons, crontab, shell rc profiles, dynamic linker preload, or Windows autostart persistence (CurrentVersion\\Run registry keys, schtasks, Startup folder)"
        severity = "HIGH"
        confidence = "MEDIUM"
        category = "persistence"
        cwe = "CWE-506"
    strings:
        $launch_agents = "Library/LaunchAgents" ascii
        $launch_daemons = "/Library/LaunchDaemons" ascii
        $ld_preload = "LD_PRELOAD=" ascii
        $dyld_insert = "DYLD_INSERT_LIBRARIES" ascii
        $etc_ld_so = "/etc/ld.so.preload" ascii
        $cron_pipe = /\|\s*crontab\s+-/
        $win_run_write = /(\breg\s+add\b|Set-ItemProperty|New-ItemProperty|\bsp\s+HKCU:|winreg\.CreateKey\w*|winreg\.SetValue\w*)[^\n]{0,260}CurrentVersion.{0,4}Run\b/
        $win_openkey_write = /winreg\.OpenKey\w*[^\n]{0,280}CurrentVersion.{0,4}Run[^\n]{0,120}(KEY_SET_VALUE|KEY_ALL_ACCESS)/
        $schtasks = /schtasks[^\n]{0,160}create/
        $ps_register_task = "Register-ScheduledTask" ascii
        $win_startup = /Start.Menu.Programs.Startup/
    condition:
        any of them
}
