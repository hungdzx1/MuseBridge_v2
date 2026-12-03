"""MuseBridgeV2 Push Wakeup Sidecar Service.

Lightweight Chromium Headless + CDP service that injects a per-agent `hatch_sess`
cookie (optionally through a per-agent HTTP/SOCKS5 proxy), checks if the Muse
session is idle, and sends a short wake-up notification so the agent checks
MuseBridgeV2 immediately without waiting for polling delay.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from typing import Any

import requests
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from cdp import CDP, CDPError, http_json
from proxy import HTTPProxyRelay, request_proxy_context, split_proxy_url

logging.basicConfig(
    level=os.environ.get("WAKEUP_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger("muse-wakeup")

SITE_URL = os.environ.get("WAKEUP_SITE_URL", "https://muse.ai/").rstrip("/") + "/"
API_KEY = os.environ.get("WAKEUP_API_KEY", "").strip()
MAX_CONCURRENCY = max(1, int(os.environ.get("WAKEUP_MAX_CONCURRENCY", "3")))
READY_TIMEOUT = float(os.environ.get("WAKEUP_READY_TIMEOUT", "25"))

_concurrency_sem = threading.BoundedSemaphore(MAX_CONCURRENCY)
_agent_locks_guard = threading.Lock()
_agent_locks: dict[str, threading.Lock] = {}

app = FastAPI(title="MuseBridgeV2 Push Wakeup Sidecar", version="1.0.0")


def _get_agent_lock(agent_id: str) -> threading.Lock:
    with _agent_locks_guard:
        lock = _agent_locks.get(agent_id)
        if lock is None:
            lock = threading.Lock()
            _agent_locks[agent_id] = lock
        return lock


def _find_chromium() -> str | None:
    candidates = [
        os.environ.get("WAKEUP_CHROMIUM", "").strip(),
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    for name in ("chromium", "chromium-browser", "google-chrome", "chrome"):
        found = shutil.which(name)
        if found:
            return found
    return None


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _parse_cookies(raw: str) -> dict[str, str]:
    """Accept raw hatch_sess value, Cookie header string, or JSON list/dict."""
    text = (raw or "").strip()
    if not text:
        return {}
    if text.startswith("{") or text.startswith("["):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return {str(k).strip(): str(v).strip() for k, v in parsed.items() if str(v).strip()}
            if isinstance(parsed, list):
                out: dict[str, str] = {}
                for item in parsed:
                    if isinstance(item, dict) and item.get("name") and item.get("value"):
                        out[str(item["name"]).strip()] = str(item["value"]).strip()
                return out
        except Exception:
            pass

    if "=" not in text:
        return {"hatch_sess": text}

    cookies: dict[str, str] = {}
    for part in text.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        k, v = k.strip(), v.strip()
        if k and v:
            cookies[k] = v
    return cookies


def _parse_proxy(proxy_url: str | None) -> dict[str, str] | None:
    raw = (proxy_url or "").strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = "http://" + raw
    return split_proxy_url({"server": raw})


def require_api_key(
    x_wakeup_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
) -> None:
    if not API_KEY:
        return
    token = (x_wakeup_key or "").strip()
    if not token and authorization:
        low = authorization.strip()
        if low.lower().startswith("bearer "):
            token = low[7:].strip()
        else:
            token = low
    if token != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid wakeup API key")


class WakeupRequest(BaseModel):
    agent_id: str = Field(..., min_length=1, max_length=128)
    display_name: str = Field(default="", max_length=128)
    cookie: str = Field(..., min_length=4)
    proxy_url: str | None = None
    message: str = Field(..., min_length=1, max_length=1000)
    skip_if_busy: bool = True


class TestProxyRequest(BaseModel):
    proxy_url: str | None = None


_BUSY_JS = """(function(){
    var stops = Array.from(document.querySelectorAll('[data-testid="hatch-composer-stop-button"]'));
    var hasStop = stops.some(function(b){ return !b.closest('[inert],[aria-hidden="true"]'); });
    if (hasStop) return true;
    var streaming = Array.from(document.querySelectorAll('[data-hatch-markdown-streaming="true"]'));
    return streaming.some(function(m){
        var item = m.closest('[data-message-item]');
        if (!item) return true;
        var btns = Array.from(item.querySelectorAll('[data-copy-exclude] button:not([aria-haspopup]):not([aria-label])'));
        return !btns.some(function(b){ return (b.innerText || '').trim().length > 0; });
    });
})()"""

_READY_JS = """(function(){
    var href = (location.href || '').toLowerCase();
    if (href.indexOf('/login') !== -1 || href.indexOf('/signin') !== -1 || href.indexOf('/auth') !== -1) {
        return 'login';
    }
    if (document.readyState !== 'complete') return 'loading';
    var h = document.querySelector('[data-hatch-shell-hydration-state]');
    if (h && h.getAttribute('data-hatch-shell-hydration-state') !== 'hydrated') return 'hydrating';
    var bodyText = document.body ? (document.body.innerText || '') : '';
    if (bodyText.indexOf('Connecting...') !== -1) return 'connecting';
    if (!document.querySelector('textarea')) {
        if (/sign in|log in|continue with google/i.test(bodyText)) return 'login';
        return 'no-ta';
    }
    return 'ready';
})()"""

_CLICK_SEND_JS = """(function(){
    var selectors = [
        'button[data-testid="hatch-composer-send-button"]',
        'button[aria-label="Send"]',
        'button[aria-label="Gửi"]',
        'button[type="submit"]'
    ];
    for (var i = 0; i < selectors.length; i++) {
        var btn = document.querySelector(selectors[i]);
        if (btn && !btn.disabled && btn.getAttribute('aria-disabled') !== 'true') {
            btn.click();
            return 'clicked';
        }
    }
    var ta = document.querySelector('textarea');
    if (ta) {
        var form = ta.closest('form') || ta.parentElement && ta.parentElement.parentElement;
        if (form) {
            var btns = Array.from(form.querySelectorAll('button')).reverse();
            for (var j = 0; j < btns.length; j++) {
                var b = btns[j];
                if (!b.disabled && b.getAttribute('aria-disabled') !== 'true' && b.offsetParent !== null) {
                    var label = (b.getAttribute('aria-label') || b.innerText || '').toLowerCase();
                    if (label.indexOf('attach') === -1 && label.indexOf('upload') === -1 && label.indexOf('stop') === -1) {
                        b.click();
                        return 'clicked';
                    }
                }
            }
        }
    }
    return 'no-button';
})()"""


def _send_wakeup_cdp(req: WakeupRequest) -> dict[str, Any]:
    chromium = _find_chromium()
    if not chromium:
        raise RuntimeError("Chromium binary not found (set WAKEUP_CHROMIUM)")

    cookies = _parse_cookies(req.cookie)
    if not cookies:
        raise ValueError("Cookie rỗng hoặc không hợp lệ")

    proxy_cfg = _parse_proxy(req.proxy_url)
    relay: HTTPProxyRelay | None = None
    proc: subprocess.Popen[bytes] | None = None
    cdp: CDP | None = None
    tmp_dir = tempfile.mkdtemp(prefix="muse_wakeup_")
    t0 = time.time()

    try:
        cdp_port = _pick_free_port()
        args = [
            chromium,
            "--headless=new",
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-gpu",
            "--disable-blink-features=AutomationControlled",
            "--window-size=1280,900",
            f"--user-data-dir={tmp_dir}",
            f"--remote-debugging-port={cdp_port}",
            "about:blank",
        ]
        if proxy_cfg:
            relay = HTTPProxyRelay(proxy_cfg)
            args.insert(-1, f"--proxy-server={relay.url}")

        proc = subprocess.Popen(
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        # Wait for CDP JSON endpoint
        ws_url = None
        deadline = time.time() + 15.0
        while time.time() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"Chromium exited early with code {proc.returncode}")
            try:
                targets = http_json(f"http://127.0.0.1:{cdp_port}/json/list", timeout=2.0)
                for t in targets:
                    if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                        ws_url = t["webSocketDebuggerUrl"]
                        break
                if ws_url:
                    break
            except Exception:
                pass
            time.sleep(0.25)

        if not ws_url:
            raise TimeoutError("Timed out waiting for Chromium CDP endpoint")

        cdp = CDP(ws_url, timeout=30.0)
        cdp.send("Page.enable")
        cdp.send("Network.enable")

        # Inject cookies for muse.ai
        exp_ts = time.time() + 7 * 86400
        for name, value in cookies.items():
            for dom in (".muse.ai", "muse.ai"):
                try:
                    cdp.send(
                        "Network.setCookie",
                        {
                            "name": name,
                            "value": value,
                            "domain": dom,
                            "path": "/",
                            "secure": True,
                            "expires": exp_ts,
                        },
                    )
                except Exception:
                    pass

        cdp.send("Page.navigate", {"url": SITE_URL})

        # Wait until Muse chat composer is hydrated
        ready_state = "timeout"
        ready_deadline = time.time() + READY_TIMEOUT
        while time.time() < ready_deadline:
            try:
                st = cdp.js(_READY_JS, timeout=5.0)
                if st == "ready":
                    ready_state = "ready"
                    break
                if st == "login":
                    ready_state = "login"
                    break
                ready_state = str(st or "unknown")
            except Exception:
                pass
            time.sleep(0.4)

        if ready_state == "login":
            return {
                "ok": False,
                "status": "session_expired",
                "detail": "Cookie hatch_sess hết hạn hoặc chưa đăng nhập muse.ai",
                "elapsed_ms": int((time.time() - t0) * 1000),
            }
        if ready_state != "ready":
            return {
                "ok": False,
                "status": "not_ready",
                "detail": f"Trang muse.ai chưa sẵn sàng ({ready_state})",
                "elapsed_ms": int((time.time() - t0) * 1000),
            }

        # Check if Muse is already busy generating / responding
        if req.skip_if_busy:
            try:
                is_busy = bool(cdp.js(_BUSY_JS, timeout=5.0))
            except Exception:
                is_busy = False
            if is_busy:
                return {
                    "ok": True,
                    "status": "skipped_busy",
                    "detail": "Agent đang xử lý/trả lời, bỏ qua đánh thức để không chen ngang",
                    "elapsed_ms": int((time.time() - t0) * 1000),
                }

        # Focus textarea with a real mouse click (matching muse2api) and inject message via React prototype setter
        try:
            rect_json = cdp.js(
                "(function(){var t=document.querySelector('textarea');if(!t)return null;"
                "t.scrollIntoView({block:'center',inline:'nearest'});t.focus();"
                "var r=t.getBoundingClientRect();"
                "return JSON.stringify({x:Math.round(r.left+r.width/2),y:Math.round(r.top+r.height/2)});})()",
                timeout=5.0,
            )
            if rect_json:
                pt = json.loads(rect_json)
                for ev in ("mousePressed", "mouseReleased"):
                    cdp.send(
                        "Input.dispatchMouseEvent",
                        {"type": ev, "x": pt["x"], "y": pt["y"], "button": "left", "clickCount": 1},
                    )
                time.sleep(0.1)
        except Exception:
            pass

        setter_js = (
            "(function(t){var ta=document.querySelector('textarea');"
            "if(!ta) return 0;"
            "ta.scrollIntoView({block:'center',inline:'nearest'});"
            "ta.focus();"
            "var s=Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,'value').set;"
            "s.call(ta,t);"
            "ta.dispatchEvent(new Event('input',{bubbles:true}));"
            "ta.dispatchEvent(new Event('change',{bubbles:true}));"
            "return (ta.value||'').length;})(%s)" % json.dumps(req.message)
        )
        val_len = cdp.js(setter_js, timeout=5.0) or 0
        if not val_len:
            cdp.send("Input.insertText", {"text": req.message})
            cdp.js(setter_js, timeout=5.0)

        time.sleep(0.15)
        clicked = "no-button"
        click_deadline = time.time() + 3.0
        while time.time() < click_deadline:
            res = cdp.js(_CLICK_SEND_JS, timeout=5.0)
            if res == "clicked":
                clicked = "clicked"
                break
            time.sleep(0.1)

        if clicked != "clicked":
            for evt_type in ("keyDown", "char", "keyUp"):
                params: dict[str, Any] = {
                    "type": evt_type,
                    "key": "Enter",
                    "code": "Enter",
                    "windowsVirtualKeyCode": 13,
                    "nativeVirtualKeyCode": 13,
                }
                if evt_type == "char":
                    params["text"] = "\r"
                    params["unmodifiedText"] = "\r"
                cdp.send("Input.dispatchKeyEvent", params)
            clicked = "enter-sent"

        # Brief wait so the browser flushes the websocket/HTTP send request
        sent_ok = False
        flush_deadline = time.time() + 4.0
        while time.time() < flush_deadline:
            try:
                remaining = int(cdp.js("(document.querySelector('textarea')||{value:''}).value.length", timeout=3.0) or 0)
                if remaining == 0:
                    sent_ok = True
                    break
            except Exception:
                pass
            time.sleep(0.25)

        time.sleep(0.8)
        return {
            "ok": sent_ok,
            "status": "sent" if sent_ok else "uncertain",
            "method": clicked,
            "detail": "Đã gửi tín hiệu đánh thức tới muse.ai" if sent_ok else "Đã bấm gửi nhưng ô nhập chưa trống hẳn",
            "elapsed_ms": int((time.time() - t0) * 1000),
        }
    finally:
        if cdp is not None:
            try:
                cdp.close()
            except Exception:
                pass
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if relay is not None:
            try:
                relay.close()
            except Exception:
                pass
        shutil.rmtree(tmp_dir, ignore_errors=True)


@app.get("/healthz")
def healthz() -> dict[str, Any]:
    chromium = _find_chromium()
    return {
        "ok": chromium is not None,
        "service": "muse-wakeup",
        "chromium": chromium,
        "max_concurrency": MAX_CONCURRENCY,
    }


@app.post("/wakeup", dependencies=[Depends(require_api_key)])
def wakeup(req: WakeupRequest) -> dict[str, Any]:
    agent_lock = _get_agent_lock(req.agent_id)
    if not agent_lock.acquire(blocking=False):
        return {
            "ok": True,
            "status": "skipped_in_flight",
            "detail": "Agent đang có 1 phiên đánh thức đang chạy",
        }
    try:
        with _concurrency_sem:
            log.info(
                "Waking up agent=%s (%s) proxy=%s",
                req.agent_id,
                req.display_name,
                "yes" if req.proxy_url else "no",
            )
            result = _send_wakeup_cdp(req)
            log.info(
                "Wakeup result agent=%s status=%s elapsed_ms=%s",
                req.agent_id,
                result.get("status"),
                result.get("elapsed_ms"),
            )
            return result
    except (CDPError, TimeoutError, ValueError, RuntimeError) as exc:
        log.warning("Wakeup error agent=%s: %s", req.agent_id, exc)
        return {"ok": False, "status": "error", "detail": str(exc)}
    except Exception as exc:
        log.exception("Unexpected wakeup error agent=%s", req.agent_id)
        return {"ok": False, "status": "error", "detail": str(exc)}
    finally:
        agent_lock.release()


@app.post("/test-proxy", dependencies=[Depends(require_api_key)])
def test_proxy(req: TestProxyRequest) -> dict[str, Any]:
    try:
        proxy_cfg = _parse_proxy(req.proxy_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        with request_proxy_context(proxy_cfg) as kw:
            resp = requests.get("https://ipinfo.io/json", timeout=12, **kw)
            resp.raise_for_status()
            data = resp.json()
            country = str(data.get("country", "")).upper()
            return {
                "ok": True,
                "ip": data.get("ip", ""),
                "country": country,
                "city": data.get("city", ""),
                "org": data.get("org", ""),
                "warning_vn": country == "VN",
            }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
