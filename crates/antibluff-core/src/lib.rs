pub mod cpu_time;
pub mod models;
pub mod pipeline;
pub mod result_cache;
pub mod sarif;

pub use cpu_time::CpuTimeSample;
pub use result_cache::{default_cache_dir, ResultCache};

pub use models::*;
pub use pipeline::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_target_spec_parsing() {
        let npm = TargetSpec::parse("npm:@babel/core@7.24.0").unwrap();
        assert_eq!(npm.ecosystem, Ecosystem::Npm);
        assert_eq!(npm.name, "@babel/core");
        assert_eq!(npm.version.as_deref(), Some("7.24.0"));

        let pypi = TargetSpec::parse("pypi:requests==2.32.3").unwrap();
        assert_eq!(pypi.ecosystem, Ecosystem::PyPi);
        assert_eq!(pypi.name, "requests");
        assert_eq!(pypi.version.as_deref(), Some("2.32.3"));

        let brew = TargetSpec::parse("brew:jq").unwrap();
        assert_eq!(brew.ecosystem, Ecosystem::Homebrew);
        assert_eq!(brew.name, "jq");
        assert_eq!(brew.version, None);

        for versioned in [
            "brew:openssl@3",
            "brew:python@3.12",
            "brew:node@20",
            "homebrew:postgresql@16",
            "brew:homebrew/core/openssl@3",
        ] {
            let spec = TargetSpec::parse(versioned).unwrap();
            assert_eq!(spec.ecosystem, Ecosystem::Homebrew);
            let expected_name = versioned
                .strip_prefix("brew:")
                .or_else(|| versioned.strip_prefix("homebrew:"))
                .unwrap();
            assert_eq!(spec.name, expected_name);
            assert_eq!(spec.version, None);
        }

        let brew_pinned = TargetSpec::parse("brew:openssl@3==3.4.0").unwrap();
        assert_eq!(brew_pinned.ecosystem, Ecosystem::Homebrew);
        assert_eq!(brew_pinned.name, "openssl@3");
        assert_eq!(brew_pinned.version.as_deref(), Some("3.4.0"));

        let ext = TargetSpec::parse(
            "https://chromewebstore.google.com/detail/ublock-origin/cjpalhdlnbpafiamejdnhcphjbkeiagm",
        )
        .unwrap();
        assert_eq!(ext.ecosystem, Ecosystem::BrowserExtension);
    }

    #[test]
    fn test_tool_plugin_spec_parsing() {
        let obs = TargetSpec::parse("obsidian:dataview@0.5.67").unwrap();
        assert_eq!(obs.ecosystem, Ecosystem::ObsidianPlugin);
        assert_eq!(obs.name, "dataview");
        assert_eq!(obs.version.as_deref(), Some("0.5.67"));
        let obs_url = TargetSpec::parse("https://obsidian.md/plugins?id=dataview").unwrap();
        assert_eq!(obs_url.ecosystem, Ecosystem::ObsidianPlugin);
        assert_eq!(obs_url.name, "dataview");

        let omz = TargetSpec::parse("omz:git").unwrap();
        assert_eq!(omz.ecosystem, Ecosystem::OhMyZsh);
        assert_eq!(omz.name, "git");
        let omz_repo = TargetSpec::parse("ohmyzsh:zsh-users/zsh-autosuggestions@v0.7.0").unwrap();
        assert_eq!(omz_repo.ecosystem, Ecosystem::OhMyZsh);
        assert_eq!(omz_repo.name, "zsh-users/zsh-autosuggestions");
        assert_eq!(omz_repo.version.as_deref(), Some("v0.7.0"));
        let omz_url =
            TargetSpec::parse("https://github.com/ohmyzsh/ohmyzsh/tree/master/plugins/docker")
                .unwrap();
        assert_eq!(omz_url.ecosystem, Ecosystem::OhMyZsh);
        assert_eq!(omz_url.name, "docker");
        let omz_theme = TargetSpec::parse(
            "https://github.com/ohmyzsh/ohmyzsh/blob/master/themes/agnoster.zsh-theme",
        )
        .unwrap();
        assert_eq!(omz_theme.name, "theme/agnoster");

        let ins = TargetSpec::parse("insomnia:insomnia-plugin-default-headers@3.6.0").unwrap();
        assert_eq!(ins.ecosystem, Ecosystem::InsomniaPlugin);
        assert_eq!(ins.name, "insomnia-plugin-default-headers");
        assert_eq!(ins.version.as_deref(), Some("3.6.0"));
        assert_eq!(ins.ecosystem.osv_name(), Some("npm"));
        let ins_url =
            TargetSpec::parse("https://insomnia.rest/plugins/insomnia-plugin-faker").unwrap();
        assert_eq!(ins_url.ecosystem, Ecosystem::InsomniaPlugin);
        assert_eq!(ins_url.name, "insomnia-plugin-faker");

        let fig = TargetSpec::parse("figma:735098390272716381").unwrap();
        assert_eq!(fig.ecosystem, Ecosystem::FigmaPlugin);
        assert_eq!(fig.name, "735098390272716381");
        let fig_url =
            TargetSpec::parse("https://www.figma.com/community/plugin/735098390272716381/iconify")
                .unwrap();
        assert_eq!(fig_url.ecosystem, Ecosystem::FigmaPlugin);
        assert_eq!(fig_url.name, "735098390272716381");

        let vs = TargetSpec::parse("vscode:ms-vscode.cpptools@1.35.6").unwrap();
        assert_eq!(vs.ecosystem, Ecosystem::VscodeExtension);
        assert_eq!(vs.name, "ms-vscode.cpptools");
        assert_eq!(vs.version.as_deref(), Some("1.35.6"));
        assert_eq!(vs.ecosystem.osv_name(), None);
        assert!(vs.ecosystem.is_tool_plugin());
        let vs_alias = TargetSpec::parse("vsix:redhat.java").unwrap();
        assert_eq!(vs_alias.ecosystem, Ecosystem::VscodeExtension);
        assert_eq!(vs_alias.name, "redhat.java");
        let vs_url = TargetSpec::parse(
            "https://marketplace.visualstudio.com/items?itemName=ms-vscode.cpptools",
        )
        .unwrap();
        assert_eq!(vs_url.ecosystem, Ecosystem::VscodeExtension);
        assert_eq!(vs_url.name, "ms-vscode.cpptools");
        let ovx_url = TargetSpec::parse("https://open-vsx.org/extension/redhat/java").unwrap();
        assert_eq!(ovx_url.ecosystem, Ecosystem::VscodeExtension);
        assert_eq!(ovx_url.name, "redhat.java");

        let cur = TargetSpec::parse("cursor:anysphere/my-plugin@v1.2.0").unwrap();
        assert_eq!(cur.ecosystem, Ecosystem::CursorPlugin);
        assert_eq!(cur.name, "anysphere/my-plugin");
        assert_eq!(cur.version.as_deref(), Some("v1.2.0"));
        assert_eq!(cur.ecosystem.osv_name(), None);
        assert!(cur.ecosystem.is_tool_plugin());
        let cur_url = TargetSpec::parse("cursor:https://github.com/anysphere/my-plugin").unwrap();
        assert_eq!(cur_url.ecosystem, Ecosystem::CursorPlugin);

        let rc = TargetSpec::parse("raycast:linear").unwrap();
        assert_eq!(rc.ecosystem, Ecosystem::RaycastExtension);
        assert_eq!(rc.name, "linear");
        assert!(rc.ecosystem.is_tool_plugin());
        let rc_url = TargetSpec::parse("https://www.raycast.com/linear/linear").unwrap();
        assert_eq!(rc_url.ecosystem, Ecosystem::RaycastExtension);
        assert_eq!(rc_url.name, "linear");
        let rc_tree =
            TargetSpec::parse("https://github.com/raycast/extensions/tree/main/extensions/brew")
                .unwrap();
        assert_eq!(rc_tree.ecosystem, Ecosystem::RaycastExtension);
        assert_eq!(rc_tree.name, "brew");

        let nvim = TargetSpec::parse("nvim:nvim-telescope/telescope.nvim@0.1.8").unwrap();
        assert_eq!(nvim.ecosystem, Ecosystem::NeovimPlugin);
        assert_eq!(nvim.name, "nvim-telescope/telescope.nvim");
        assert_eq!(nvim.version.as_deref(), Some("0.1.8"));
        assert!(nvim.ecosystem.is_tool_plugin());
        let neovim_url = TargetSpec::parse("neovim:https://github.com/folke/lazy.nvim").unwrap();
        assert_eq!(neovim_url.ecosystem, Ecosystem::NeovimPlugin);
    }

    #[test]
    fn test_ecosystem_prefix_over_existing_local_path() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("lodash");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(
            pkg.join("package.json"),
            r#"{"name":"lodash","version":"4.17.21"}"#,
        )
        .unwrap();

        // An absolute path after the prefix classifies the on-disk copy with the prefix's
        // rules; nothing is fetched.
        let npm = TargetSpec::parse(&format!("npm:{}", pkg.display())).unwrap();
        assert_eq!(npm.ecosystem, Ecosystem::Npm);
        assert_eq!(npm.local_path.as_deref(), Some(pkg.as_path()));
        assert_eq!(npm.name, "lodash", "the directory name seeds the spec name");
        assert_eq!(npm.version, None);

        let pypi = TargetSpec::parse(&format!("pypi:{}", pkg.display())).unwrap();
        assert_eq!(pypi.ecosystem, Ecosystem::PyPi);
        assert!(pypi.local_path.is_some());

        let vscode = TargetSpec::parse(&format!("vscode:{}", dir.path().display())).unwrap();
        assert_eq!(vscode.ecosystem, Ecosystem::VscodeExtension);
        assert!(vscode.local_path.is_some());

        let brew = TargetSpec::parse(&format!("brew:{}", pkg.display())).unwrap();
        assert_eq!(brew.ecosystem, Ecosystem::Homebrew);
        assert!(brew.local_path.is_some());

        // `~`-relative paths expand to the home directory.
        let home = dirs::home_dir().unwrap();
        let home_pkg = home.join("antibluff-parse-test-pkg");
        std::fs::create_dir_all(&home_pkg).unwrap();
        let tilded = TargetSpec::parse("npm:~/antibluff-parse-test-pkg").unwrap();
        assert_eq!(tilded.ecosystem, Ecosystem::Npm);
        assert_eq!(tilded.local_path.as_deref(), Some(home_pkg.as_path()));
        std::fs::remove_dir_all(&home_pkg).unwrap();

        // A nonexistent absolute path stays a registry target (previous behaviour).
        let missing = TargetSpec::parse("npm:/definitely/not/a/real/path").unwrap();
        assert!(missing.local_path.is_none());
        assert_eq!(missing.ecosystem, Ecosystem::Npm);
        assert_eq!(missing.name, "/definitely/not/a/real/path");
    }

    #[test]
    fn test_manifest_shape_detection() {
        let obsidian = serde_json::json!({
            "id": "dataview", "name": "Dataview", "version": "0.5.67",
            "minAppVersion": "0.13.11", "isDesktopOnly": false
        });
        assert_eq!(
            plugin_ecosystem_from_manifest_json(&obsidian),
            Some(Ecosystem::ObsidianPlugin)
        );
        let figma = serde_json::json!({
            "id": "735098390272716381", "name": "Iconify", "api": "1.0.0",
            "main": "dist/plugin.js", "ui": "dist/index.html", "editorType": ["figma"]
        });
        assert_eq!(
            plugin_ecosystem_from_manifest_json(&figma),
            Some(Ecosystem::FigmaPlugin)
        );
        let chrome = serde_json::json!({ "manifest_version": 3, "name": "x", "version": "1" });
        assert_eq!(plugin_ecosystem_from_manifest_json(&chrome), None);
    }

    #[test]
    fn test_agent_plugin_manifest_shape() {
        let agent_std = serde_json::json!({
            "$schema": "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
            "name": "my-plugin",
            "version": "1.0.0"
        });
        assert!(is_agent_plugin_manifest(&agent_std));

        let cursor_shape = serde_json::json!({
            "name": "my-plugin",
            "mcpServers": { "code-review": { "command": "./bin/code-review" } }
        });
        assert!(is_agent_plugin_manifest(&cursor_shape));

        // npm `package.json` shapes must not be mistaken for plugin manifests.
        let npm =
            serde_json::json!({ "name": "pkg", "dependencies": { "x": "1" }, "main": "i.js" });
        assert!(!is_agent_plugin_manifest(&npm));
        let unnamed = serde_json::json!({ "mcpServers": {} });
        assert!(!is_agent_plugin_manifest(&unnamed));
    }
}
