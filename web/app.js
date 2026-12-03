(function (root) {
  "use strict";

  const QR = root.LocalQR;

  const state = {
    lanUrl: window.location.origin + "/",
    pinRequired: false,
    authenticated: true,
    files: [],
    clips: [],
    uploading: false,
  };

  const els = {
    statusPill: document.getElementById("status-pill"),
    qrCanvas: document.getElementById("qr-canvas"),
    lanUrlBox: document.getElementById("lan-url-box"),
    btnCopyUrl: document.getElementById("btn-copy-url"),
    btnDownloadQr: document.getElementById("btn-download-qr"),
    fileCount: document.getElementById("file-count"),
    btnDownloadAll: document.getElementById("btn-download-all"),
    btnRefresh: document.getElementById("btn-refresh"),
    dropzone: document.getElementById("dropzone"),
    btnPickFiles: document.getElementById("btn-pick-files"),
    fileInput: document.getElementById("file-input"),
    progressWrap: document.getElementById("progress-wrap"),
    progressFill: document.getElementById("progress-fill"),
    progressLabel: document.getElementById("progress-label"),
    fileList: document.getElementById("file-list"),
    clipForm: document.getElementById("clip-form"),
    clipInput: document.getElementById("clip-input"),
    clipList: document.getElementById("clip-list"),
    pinModal: document.getElementById("pin-modal"),
    pinForm: document.getElementById("pin-form"),
    pinInput: document.getElementById("pin-input"),
    toast: document.getElementById("toast"),
  };

  let toastTimer = null;
  function showToast(msg) {
    els.toast.textContent = msg;
    els.toast.classList.add("visible");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      els.toast.classList.remove("visible");
    }, 2200);
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
    if (bytes < 1024 * 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(2) + " MB";
    return (bytes / (1024 * 1024 * 1024)).toFixed(2) + " GB";
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(function () {
        fallbackCopy(text);
      });
    }
    fallbackCopy(text);
    return Promise.resolve();
  }

  function fallbackCopy(text) {
    const area = document.createElement("textarea");
    area.value = text;
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand("copy");
    } catch (err) {
      // Ignore if blocked
    }
    document.body.removeChild(area);
  }

  function updateQR(url) {
    state.lanUrl = url;
    els.lanUrlBox.textContent = url;
    try {
      QR.renderCanvas(els.qrCanvas, url);
    } catch (err) {
      // Ignore oversized URL fallback
    }
  }

  function fetchInfo() {
    return fetch("/api/info")
      .then(function (r) {
        if (!r.ok) throw new Error("Server unreachable");
        return r.json();
      })
      .then(function (info) {
        state.pinRequired = Boolean(info.pinRequired);
        state.authenticated = Boolean(info.authenticated);
        updateQR(info.lanUrl || window.location.origin + "/");
        els.statusPill.textContent = state.pinRequired
          ? state.authenticated
            ? "LAN Online • PIN Unlocked"
            : "LAN Online • Locked"
          : "LAN Online • Ready";
        els.pinModal.classList.toggle("open", state.pinRequired && !state.authenticated);
        if (!state.pinRequired || state.authenticated) {
          return Promise.all([refreshFiles(), refreshClips()]);
        }
        return null;
      })
      .catch(function () {
        els.statusPill.textContent = "Disconnected";
      });
  }

  function refreshFiles() {
    return fetch("/api/files")
      .then(function (r) {
        if (r.status === 401) {
          state.authenticated = false;
          els.pinModal.classList.add("open");
          return null;
        }
        if (!r.ok) throw new Error("Failed to list files");
        return r.json();
      })
      .then(function (data) {
        if (!data) return;
        state.files = data.files || [];
        renderFiles();
      })
      .catch(function () {});
  }

  function refreshClips() {
    return fetch("/api/clipboard")
      .then(function (r) {
        if (r.status === 401) return null;
        if (!r.ok) throw new Error("Failed to load clipboard");
        return r.json();
      })
      .then(function (data) {
        if (!data) return;
        state.clips = data.clips || [];
        renderClips();
      })
      .catch(function () {});
  }

  function renderFiles() {
    els.fileCount.textContent = String(state.files.length);
    els.btnDownloadAll.style.display = state.files.length > 0 ? "inline-flex" : "none";
    els.fileList.innerHTML = "";

    if (state.files.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-box";
      empty.textContent = "No shared files yet — drop files above to share across devices.";
      els.fileList.appendChild(empty);
      return;
    }

    state.files.forEach(function (f) {
      const row = document.createElement("div");
      row.className = "file-item";

      const left = document.createElement("div");
      left.className = "file-left";

      const encoded = encodeURIComponent(f.name);
      if (f.isImage) {
        const img = document.createElement("img");
        img.className = "file-thumb";
        img.src = "/api/files/" + encoded + "?inline=1";
        img.alt = f.name;
        left.appendChild(img);
      } else {
        const badge = document.createElement("div");
        badge.className = "file-badge";
        const ext = f.name.indexOf(".") !== -1 ? f.name.split(".").pop().slice(0, 4).toUpperCase() : "FILE";
        badge.textContent = ext;
        left.appendChild(badge);
      }

      const meta = document.createElement("div");
      meta.className = "file-meta";

      const nameEl = document.createElement("div");
      nameEl.className = "file-name";
      nameEl.setAttribute("dir", "auto");
      nameEl.textContent = f.name;

      const subEl = document.createElement("div");
      subEl.className = "file-sub";
      subEl.textContent = formatBytes(f.size) + " • " + f.modifiedAt;

      meta.appendChild(nameEl);
      meta.appendChild(subEl);
      left.appendChild(meta);

      const actions = document.createElement("div");
      actions.className = "file-actions";

      const dl = document.createElement("a");
      dl.className = "btn btn-primary btn-sm";
      dl.href = "/api/files/" + encoded;
      dl.setAttribute("download", f.name);
      dl.textContent = "Download";

      const del = document.createElement("button");
      del.className = "btn btn-danger btn-sm";
      del.type = "button";
      del.textContent = "Delete";
      del.addEventListener("click", function () {
        fetch("/api/files/" + encoded, { method: "DELETE" })
          .then(function (r) {
            if (r.ok) {
              showToast("Deleted " + f.name);
              refreshFiles();
            }
          })
          .catch(function () {});
      });

      actions.appendChild(dl);
      actions.appendChild(del);
      row.appendChild(left);
      row.appendChild(actions);
      els.fileList.appendChild(row);
    });
  }

  function renderClips() {
    els.clipList.innerHTML = "";
    if (state.clips.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-box";
      empty.textContent = "Clipboard is empty — send text or links above.";
      els.clipList.appendChild(empty);
      return;
    }

    state.clips.forEach(function (c) {
      const item = document.createElement("div");
      item.className = "clip-item";

      const bodyWrap = document.createElement("div");
      bodyWrap.className = "clip-body";

      const textEl = document.createElement("div");
      textEl.setAttribute("dir", "auto");
      textEl.textContent = c.text;

      const timeEl = document.createElement("div");
      timeEl.className = "clip-time";
      timeEl.textContent = c.createdAt;

      bodyWrap.appendChild(textEl);
      bodyWrap.appendChild(timeEl);

      const actions = document.createElement("div");
      actions.className = "file-actions";

      const copyBtn = document.createElement("button");
      copyBtn.className = "btn btn-sm";
      copyBtn.type = "button";
      copyBtn.textContent = "Copy";
      copyBtn.addEventListener("click", function () {
        copyText(c.text).then(function () {
          showToast("Copied to clipboard");
        });
      });

      const delBtn = document.createElement("button");
      delBtn.className = "btn btn-danger btn-sm";
      delBtn.type = "button";
      delBtn.textContent = "×";
      delBtn.addEventListener("click", function () {
        fetch("/api/clipboard/" + encodeURIComponent(c.id), { method: "DELETE" })
          .then(function (r) {
            if (r.ok) refreshClips();
          })
          .catch(function () {});
      });

      actions.appendChild(copyBtn);
      actions.appendChild(delBtn);
      item.appendChild(bodyWrap);
      item.appendChild(actions);
      els.clipList.appendChild(item);
    });
  }

  function uploadFile(file) {
    return new Promise(function (resolve, reject) {
      const xhr = new XMLHttpRequest();
      xhr.open("PUT", "/api/files");
      xhr.setRequestHeader("X-Filename", encodeURIComponent(file.name));

      xhr.upload.onprogress = function (e) {
        if (e.lengthComputable) {
          const pct = Math.round((e.loaded / e.total) * 100);
          els.progressFill.style.width = pct + "%";
          els.progressLabel.textContent = "Uploading " + file.name + " (" + pct + "%)";
        }
      };

      xhr.onload = function () {
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve();
        } else {
          reject(new Error("Upload failed (" + xhr.status + ")"));
        }
      };

      xhr.onerror = function () {
        reject(new Error("Network error during upload"));
      };

      xhr.send(file);
    });
  }

  function handleUploadList(fileList) {
    const files = Array.from(fileList || []);
    if (files.length === 0 || state.uploading) return;

    state.uploading = true;
    els.progressWrap.classList.add("active");
    els.progressFill.style.width = "0%";

    let chain = Promise.resolve();
    files.forEach(function (file) {
      chain = chain.then(function () {
        els.progressLabel.textContent = "Preparing " + file.name + "...";
        return uploadFile(file);
      });
    });

    chain
      .then(function () {
        showToast("Uploaded " + files.length + (files.length === 1 ? " file" : " files"));
        return refreshFiles();
      })
      .catch(function (err) {
        showToast(err.message || "Upload failed");
      })
      .finally(function () {
        state.uploading = false;
        els.progressWrap.classList.remove("active");
        els.fileInput.value = "";
      });
  }

  // Event Listeners
  els.btnCopyUrl.addEventListener("click", function () {
    copyText(state.lanUrl).then(function () {
      showToast("Copied LAN URL");
    });
  });

  els.btnDownloadQr.addEventListener("click", function () {
    const svg = QR.renderSVG(state.lanUrl);
    const blob = new Blob([svg], { type: "image/svg+xml" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "localshare-qr.svg";
    a.click();
    setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1000);
    showToast("QR SVG downloaded");
  });

  els.btnRefresh.addEventListener("click", function () {
    fetchInfo();
    showToast("Refreshed");
  });

  els.btnPickFiles.addEventListener("click", function (e) {
    e.stopPropagation();
    els.fileInput.click();
  });

  els.dropzone.addEventListener("click", function () {
    els.fileInput.click();
  });

  els.fileInput.addEventListener("change", function () {
    handleUploadList(els.fileInput.files);
  });

  els.dropzone.addEventListener("dragover", function (e) {
    e.preventDefault();
    els.dropzone.classList.add("drag-over");
  });

  els.dropzone.addEventListener("dragleave", function () {
    els.dropzone.classList.remove("drag-over");
  });

  els.dropzone.addEventListener("drop", function (e) {
    e.preventDefault();
    els.dropzone.classList.remove("drag-over");
    if (e.dataTransfer && e.dataTransfer.files) {
      handleUploadList(e.dataTransfer.files);
    }
  });

  els.clipForm.addEventListener("submit", function (e) {
    e.preventDefault();
    const text = els.clipInput.value.trim();
    if (!text) return;
    fetch("/api/clipboard", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: text }),
    })
      .then(function (r) {
        if (!r.ok) throw new Error("Failed to send clip");
        els.clipInput.value = "";
        showToast("Sent to shared clipboard");
        return refreshClips();
      })
      .catch(function (err) {
        showToast(err.message || "Error");
      });
  });

  els.pinForm.addEventListener("submit", function (e) {
    e.preventDefault();
    const pin = els.pinInput.value;
    fetch("/api/auth", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pin: pin }),
    })
      .then(function (r) {
        if (!r.ok) throw new Error("Incorrect PIN");
        els.pinInput.value = "";
        els.pinModal.classList.remove("open");
        showToast("Unlocked!");
        return fetchInfo();
      })
      .catch(function (err) {
        showToast(err.message || "Incorrect PIN");
      });
  });

  fetchInfo();
  setInterval(function () {
    if (!state.pinRequired || state.authenticated) {
      refreshFiles();
      refreshClips();
    }
  }, 2500);
})(window);
