const dot = document.getElementById("dot");
const statusTitle = document.getElementById("status-title");
const statusDetail = document.getElementById("status-detail");
const refresh = document.getElementById("refresh");

document.getElementById("ext-id").textContent = `extension id: ${chrome.runtime.id}`;

function render(ok, title, detail) {
  dot.className = `dot ${ok ? "ok" : "error"}`;
  statusTitle.textContent = title;
  statusDetail.textContent = detail;
}

function check() {
  dot.className = "dot checking";
  statusTitle.textContent = "正在检查桥接…";
  statusDetail.textContent = "连接 LibrePass native bridge";
  chrome.runtime.sendMessage(
    {
      type: "librepass-webauthn",
      id: `status-${Date.now()}`,
      op: "status",
    },
    (response) => {
      const lastError = chrome.runtime.lastError;
      if (lastError) {
        render(false, "扩展后台不可用", lastError.message);
        return;
      }
      if (response && response.ok && response.result) {
        const result = response.result;
        if (result.transport === "ble" && result.device) {
          const device = result.device;
          const rtt = result.rttMs != null ? ` · RTT ${result.rttMs} ms` : "";
          render(
            true,
            "桥接就绪（BLE LibreKey）",
            `${device.name || "LibreKey"} · ${device.address || device.id} · MTU ${
              device.mtu
            }${rtt}`
          );
        } else {
          render(
            true,
            "桥接就绪",
            `LibrePass TCP: ${result.upstream}（channel 0x${Number(
              result.channel
            )
              .toString(16)
              .padStart(8, "0")}）`
          );
        }
      } else {
        const error = (response && response.error) || {};
        render(false, error.name || "连接失败", error.message || "未知错误");
      }
    }
  );
}

refresh.addEventListener("click", check);
check();
