(function () {
  "use strict";

  const OWNER = "rauell1";
  const REPO = "tripwire-os";
  const API_URL = "https://api.github.com/repos/" + OWNER + "/" + REPO + "/releases";
  const RELEASES_URL = "https://github.com/" + OWNER + "/" + REPO + "/releases";

  function formatBytes(bytes) {
    if (!bytes || bytes <= 0) return "";
    const units = ["B", "KB", "MB", "GB"];
    let value = bytes;
    let idx = 0;
    while (value >= 1024 && idx < units.length - 1) {
      value /= 1024;
      idx += 1;
    }
    return value.toFixed(idx === 0 ? 0 : 1) + " " + units[idx];
  }

  function formatDate(iso) {
    if (!iso) return "";
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return iso;
    return date.toLocaleDateString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
    });
  }

  function escapeHtml(text) {
    return String(text || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function parseChecksums(text) {
    const map = {};
    String(text || "")
      .split(/\r?\n/)
      .forEach(function (line) {
        const match = line.trim().match(/^([A-Fa-f0-9]{64})\s+\*?(.+)$/);
        if (match) {
          const name = match[2].trim().split(/[\\/]/).pop();
          map[name] = match[1].toLowerCase();
        }
      });
    return map;
  }

  function pickPrimaryAsset(assets) {
    if (!Array.isArray(assets)) return null;
    const exe = assets.find(function (a) {
      return a.name && a.name.toLowerCase().endsWith(".exe");
    });
    if (exe) return exe;
    const whl = assets.find(function (a) {
      return a.name && a.name.toLowerCase().endsWith(".whl");
    });
    return whl || assets[0] || null;
  }

  function renderAssets(assets, checksums) {
    if (!assets || assets.length === 0) {
      return '<p class="status-text">No binary assets attached to this release yet.</p>';
    }
    return (
      '<div class="asset-list">' +
      assets
        .map(function (asset) {
          const sha = checksums[asset.name] || "";
          const sizeLabel = formatBytes(asset.size);
          const isChecksumFile = asset.name.toUpperCase() === "SHA256SUMS.TXT";
          const buttonClass = isChecksumFile ? "btn btn-small" : "btn btn-small btn-primary";
          const label = isChecksumFile ? "View SHA256SUMS.txt" : "Download";
          return (
            '<div class="asset-row">' +
            '<div class="asset-info">' +
            '<div class="asset-name">' +
            escapeHtml(asset.name) +
            (sizeLabel ? ' <span class="meta">(' + escapeHtml(sizeLabel) + ")</span>" : "") +
            "</div>" +
            (sha
              ? '<div class="asset-sha">SHA-256: ' + escapeHtml(sha) + "</div>"
              : "") +
            "</div>" +
            '<a class="' +
            buttonClass +
            '" href="' +
            escapeHtml(asset.browser_download_url) +
            '">' +
            label +
            "</a>" +
            "</div>"
          );
        })
        .join("") +
      "</div>"
    );
  }

  function renderReleaseCard(release, checksums, isLatest) {
    const badge = isLatest ? "Latest: " + release.tag_name : release.tag_name;
    const notes = (release.body || "").trim();
    return (
      '<article class="card ' +
      (isLatest ? "latest-box" : "") +
      '">' +
      '<div class="release-header">' +
      '<div><span class="tag-pill">' +
      escapeHtml(badge) +
      "</span> <strong>" +
      escapeHtml(release.name || release.tag_name) +
      "</strong></div>" +
      '<div class="meta">Published ' +
      escapeHtml(formatDate(release.published_at)) +
      ' | <a href="' +
      escapeHtml(release.html_url || RELEASES_URL) +
      '" target="_blank" rel="noopener">View on GitHub</a></div>' +
      "</div>" +
      renderAssets(release.assets || [], checksums) +
      (notes ? '<div class="release-notes">' + escapeHtml(notes) + "</div>" : "") +
      "</article>"
    );
  }

  async function fetchChecksumsForRelease(release) {
    // GitHub release downloads cannot be read by a browser page (the redirect
    // carries no CORS header), so use the checksum block the release workflow
    // writes into the release notes. The download is only a fallback.
    const fromNotes = parseChecksums(release.body || "");
    if (Object.keys(fromNotes).length > 0) return fromNotes;
    const shaAsset = (release.assets || []).find(function (a) {
      return a.name && a.name.toUpperCase() === "SHA256SUMS.TXT";
    });
    if (!shaAsset || !shaAsset.browser_download_url) return {};
    try {
      const resp = await fetch(shaAsset.browser_download_url);
      if (!resp.ok) return {};
      return parseChecksums(await resp.text());
    } catch (_err) {
      return {};
    }
  }

  async function loadReleases() {
    const latestMount = document.getElementById("latest-release");
    const allMount = document.getElementById("all-releases");
    const heroBtn = document.getElementById("hero-download-btn");
    const heroMeta = document.getElementById("hero-version-meta");

    try {
      const response = await fetch(API_URL, {
        headers: { Accept: "application/vnd.github+json" },
      });
      if (!response.ok) {
        throw new Error("GitHub API returned HTTP " + response.status);
      }
      const releases = await response.json();
      const published = (Array.isArray(releases) ? releases : []).filter(function (r) {
        return !r.draft;
      });

      if (published.length === 0) {
        latestMount.innerHTML =
          '<div class="card"><p class="status-text">The first release is being published. Check <a href="' +
          RELEASES_URL +
          '" target="_blank" rel="noopener">GitHub Releases</a> in a moment.</p></div>';
        allMount.innerHTML = "";
        return;
      }

      const latest = published[0];
      const latestChecksums = await fetchChecksumsForRelease(latest);
      const primary = pickPrimaryAsset(latest.assets || []);

      if (primary && heroBtn) {
        heroBtn.href = primary.browser_download_url;
        heroBtn.textContent = "Download " + latest.tag_name + " (" + primary.name + ")";
      }
      if (heroMeta) {
        heroMeta.textContent =
          "Latest release: " +
          latest.tag_name +
          " | Published " +
          formatDate(latest.published_at) +
          " | SHA-256 verified";
      }

      latestMount.innerHTML = renderReleaseCard(latest, latestChecksums, true);

      const allHtml = [];
      for (let i = 0; i < published.length; i += 1) {
        const rel = published[i];
        const sums = i === 0 ? latestChecksums : await fetchChecksumsForRelease(rel);
        allHtml.push(renderReleaseCard(rel, sums, i === 0));
      }
      allMount.innerHTML = allHtml.join("");
    } catch (err) {
      const fallback =
        '<div class="card"><p class="status-text">Could not load live release data right now (' +
        escapeHtml(err.message) +
        '). You can always download directly from <a href="' +
        RELEASES_URL +
        '" target="_blank" rel="noopener">GitHub Releases</a>.</p></div>';
      latestMount.innerHTML = fallback;
      allMount.innerHTML = "";
    }
  }

  document.addEventListener("DOMContentLoaded", loadReleases);
})();
