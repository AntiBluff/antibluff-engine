//! Visual Studio / VS Code marketplace extensions (`.vsix`).
//!
//! Three registries serve the same package format. The Visual Studio Marketplace hosts the
//! extensions that VS Code and Visual Studio install by default; Open VSX is the vendor-neutral
//! registry that VSCodium (and Cursor, unless switched) installs from; Cursor's gallery
//! (`marketplace.cursorapi.com`) is a marketplace mirror speaking the same `extensionquery`
//! protocol and is the only public home of Cursor's own `anysphere.*` extensions
//! (cursorpyright, remote-ssh, remote-containers) and the `ms-*` builds Cursor ships. A
//! `.vsix` is a ZIP with `extension.vsixmanifest` (XML identity) and the real deliverable
//! under `extension/`.
//!
//! Quirk verified against the live service: the Marketplace's
//! `.../publishers/{p}/vsextensions/{n}/{v}/vspackage` endpoint answers with a **gzip stream**
//! (magic `1f 8b`) even when the client never asked for gzip, while the CDN asset URLs from
//! the query API serve a plain ZIP. Every downloaded body is therefore magic-sniffed and
//! decompressed before unpacking. Cursor's mirror serves a plain ZIP both ways (the asset
//! URLs redirect to `downloads.cursor.com`).

mod archive;
mod marketplace;
mod marketplace_meta;
mod openvsx;
mod source;

#[cfg(test)]
mod tests;

use crate::ArtifactFetcher;
use antibluff_core::{ExtractedArtifact, TargetSpec};
use anyhow::{Context, Result};

pub(crate) use archive::download_and_extract_vsix_release;

use self::marketplace::{
    gallery_lookup, select_version, CURSOR_GALLERY, VISUAL_STUDIO_MARKETPLACE,
};
use self::marketplace_meta::build_marketplace_artifact;
use self::source::{resolve_source, VsixSource};

pub async fn fetch_vsix(
    fetcher: &ArtifactFetcher,
    target: &TargetSpec,
) -> Result<ExtractedArtifact> {
    match resolve_source(target)? {
        VsixSource::Marketplace { publisher, name } => {
            if let Some(market) =
                gallery_lookup(fetcher, &VISUAL_STUDIO_MARKETPLACE, &publisher, &name).await?
            {
                let version = select_version(&market.versions, target.version.as_deref())
                    .with_context(|| {
                        format!(
                            "Version '{}' not found for marketplace extension {}.{}",
                            target.version.as_deref().unwrap_or("latest"),
                            publisher,
                            name
                        )
                    })?;
                return build_marketplace_artifact(
                    fetcher,
                    target,
                    &publisher,
                    &name,
                    &market,
                    version,
                    &VISUAL_STUDIO_MARKETPLACE,
                )
                .await;
            }

            // Cursor/VSCodium default to Open VSX, so try it when the Marketplace
            // has no such publisher.extension; Cursor's own gallery mirror is the
            // last stop and the only public home of the `anysphere.*` extensions
            // Cursor ships with the editor.
            let openvsx_err = match openvsx::openvsx_fetch(
                fetcher,
                target,
                &publisher,
                &name,
                target.version.as_deref(),
            )
            .await
            {
                Ok(artifact) => return Ok(artifact),
                Err(err) => err,
            };

            match gallery_lookup(fetcher, &CURSOR_GALLERY, &publisher, &name).await {
                Ok(Some(cursor_ext)) => {
                    let version = select_version(&cursor_ext.versions, target.version.as_deref())
                        .with_context(|| {
                        format!(
                            "Version '{}' not found for Cursor gallery extension {}.{}",
                            target.version.as_deref().unwrap_or("latest"),
                            publisher,
                            name
                        )
                    })?;
                    build_marketplace_artifact(
                        fetcher,
                        target,
                        &publisher,
                        &name,
                        &cursor_ext,
                        version,
                        &CURSOR_GALLERY,
                    )
                    .await
                }
                Ok(None) => Err(openvsx_err).context(format!(
                    "{}.{} was not found on the Visual Studio Marketplace, Open \
                     VSX, or the Cursor gallery",
                    publisher, name
                )),
                Err(cursor_err) => Err(openvsx_err.context(cursor_err)).context(format!(
                    "{}.{} was not found on the Visual Studio Marketplace; the \
                     Open VSX and Cursor gallery fallbacks failed as well",
                    publisher, name
                )),
            }
        }
        VsixSource::OpenVsx { namespace, name } => {
            openvsx::openvsx_fetch(
                fetcher,
                target,
                &namespace,
                &name,
                target.version.as_deref(),
            )
            .await
        }
        VsixSource::DirectUrl { url } => archive::direct_url_fetch(fetcher, target, &url).await,
    }
}
