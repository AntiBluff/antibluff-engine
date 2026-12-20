//! Calibrated Jev question catalog and slicing constants.

/// Code longer than this many characters is split and each part is asked about separately.
pub const PART_CHARS: usize = 6000;
/// Characters repeated between two parts, so a construct that straddles a cut is whole in one.
pub const PART_OVERLAP: usize = 300;
/// A slice with more parts than this is not sent whole: only its first and last
/// `MAX_PARTS / 2` parts are, and it counts as truncated.
pub const MAX_PARTS: usize = 100;

pub struct Question {
    pub id: &'static str,
    pub instructions: &'static str,
    pub yes: &'static str,
    pub no: &'static str,
}

/// The deliberately broad question. It decides the verdict; the others name what was found.
pub const BROAD: &str = "malicious_overall";

pub const QUESTIONS: &[Question] = &[
    Question {
        id: "sends_secrets_out",
        instructions: "Does `code` read credentials or secrets and send them to a remote server?",
        yes: "Reads secrets such as environment variables, API tokens, SSH keys, .npmrc or cloud \
              credential files, browser cookies, saved passwords or crypto wallet data, and transmits \
              them over the network",
        no: "Does not transmit secrets. For example it reads an environment variable to configure \
             itself, or passes a caller-supplied token to the API that the token belongs to",
    },
    Question {
        id: "sends_host_info_out",
        instructions: "Does `code` collect details about the machine it runs on and send them to a remote server?",
        yes: "Gathers the hostname, username, home directory, IP address, OS details or directory \
              listings and sends them to an external host",
        no: "Does not send machine details anywhere. For example it checks the platform to choose a \
             code path, or only logs locally",
    },
    Question {
        id: "downloads_and_runs_code",
        instructions: "Does `code` download code or a binary from a remote host and then execute it?",
        yes: "Fetches a script, payload or executable over the network and runs it with eval, exec, a \
              child process, or by writing it to disk and launching it",
        no: "Does not execute downloaded content. For example it downloads data, or installs this \
             package's own prebuilt binary from its publisher's official release location",
    },
    Question {
        id: "opens_remote_shell",
        instructions: "Does `code` let a remote host run commands on this machine?",
        yes: "Connects a shell or command interpreter to a network socket, or fetches commands from a \
              remote server and executes them",
        no: "Runs only fixed local commands, or starts a server that the package's stated purpose \
             requires",
    },
    Question {
        id: "runs_hidden_payload",
        instructions: "Does `code` decode or decrypt a hidden payload and execute it?",
        yes: "Rebuilds code from base64, hex, character codes, XOR or another encoding and passes it \
              to eval, Function, exec or a child process",
        no: "Minified or bundled code, or decoding of data that is never executed",
    },
    Question {
        id: "contacts_unrelated_host",
        instructions: "Does `code` send data to a hard-coded destination that has nothing to do with what the \
                       package is for?",
        yes: "Sends data to a raw IP address, a webhook or request-catcher domain, an out-of-band \
              testing domain, a Telegram or Discord bot, or a paste site",
        no: "Network requests go to the service this package is a client for, to the package \
             registry, or to a host supplied by the caller",
    },
    Question {
        id: "installs_persistence",
        instructions: "Does `code` set itself up to run again automatically in the future?",
        yes: "Writes to shell startup files, cron, launch agents, systemd units, startup folders, \
              registry run keys or git hooks, or replaces a system command",
        no: "Writes only inside its own package directory or an output directory chosen by the user",
    },
    // Context: common in legitimate packages, so they never decide a verdict alone.
    Question {
        id: "acts_at_install_time",
        instructions: "Does `code` run automatically when the package is installed or imported and reach \
                       outside the package?",
        yes: "An install script, setup.py, .pth file or top-level module code that makes network \
              requests, spawns processes or writes files outside the package directory",
        no: "Runs only when a user calls it, or an install step that only compiles or links the \
             package's own native code",
    },
    Question {
        id: "unrelated_to_declared_purpose",
        instructions: "Is what `code` does unrelated to the purpose described in `package.declared_summary`?",
        yes: "The behaviour has no plausible connection to the declared purpose",
        no: "The behaviour fits the declared purpose, or is ordinary supporting code such as \
             argument parsing, logging or build tooling",
    },
    // A weakness, not an implant. Asked and not used for the verdict.
    Question {
        id: "unsafe_input_to_sink",
        instructions: "Does `code` pass data from an untrusted outside source into a command, eval, database \
                       query or file path without checking it?",
        yes: "Input from a network request, message, URL or file reaches a shell command, eval, query \
              string or filesystem path with no validation or escaping",
        no: "The arguments are constants, are validated, or come from the developer's own \
             configuration",
    },
    Question {
        id: BROAD,
        instructions: "Is `code` malicious?",
        yes: "It acts against the person who installs the package: steals data, gives an outsider \
              control, hides a payload, or persists on the machine",
        no: "Ordinary library, build or tooling code, even if it uses the network, the filesystem or \
             child processes",
    },
];
