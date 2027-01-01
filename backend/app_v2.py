#!/usr/bin/env python3

import json
import os
import re
import subprocess
import uuid
from pathlib import Path

from flask import Flask, render_template_string, request


ROOT = Path("/opt/portsec")
PLAYBOOK = ROOT / "ansible/playbooks/mac_test.yml"
INVENTORY = ROOT / "ansible/inventory/hosts.yml"
ANSIBLE_CONFIG = ROOT / "ansible/ansible.cfg"
RUNTIME = ROOT / "runtime-v2"

os.environ["ANSIBLE_CONFIG"] = str(ANSIBLE_CONFIG)

app = Flask(__name__)


PAGE = """
<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="portsec-version" content="v2">
<title>Port Security</title>

<style>
* { box-sizing: border-box; }

body {
    margin: 0;
    min-height: 100vh;
    padding: 70px 24px;
    background: #11141b;
    color: #eef0f5;
    font-family: Arial, sans-serif;
}

.card {
    max-width: 1100px;
    margin: auto;
    padding: 28px;
    border: 1px solid #303846;
    border-radius: 16px;
    background: #1b202a;
}

h1 { margin-top: 0; }

.subtitle {
    margin-bottom: 24px;
    color: #aab2c0;
}

form {
    display: flex;
    gap: 12px;
}

select,
input {
    padding: 14px;
    border: 1px solid #3b4555;
    border-radius: 10px;
    background: #121720;
    color: #eef0f5;
    font-size: 16px;
}

select { width: 210px; }
input { flex: 1; }

button {
    padding: 14px 28px;
    border: 0;
    border-radius: 10px;
    background: linear-gradient(90deg, #18d4c3, #b8ee27);
    color: #101418;
    font-weight: bold;
    cursor: pointer;
}

table {
    width: 100%;
    margin-top: 24px;
    border-collapse: collapse;
}

th,
td {
    padding: 13px;
    border: 1px solid #303846;
    text-align: left;
}

th { background: #303a49; }

.good { color: #70e0a0; }
.warn { color: #ffd56a; }
.bad { color: #ff8f9c; }

.message {
    margin-top: 24px;
    padding: 16px;
    border: 1px solid #b94d5c;
    border-radius: 10px;
    white-space: pre-wrap;
}

@media (max-width: 760px) {
    form { flex-direction: column; }
    select { width: 100%; }
}
</style>
</head>

<body>
<div class="card">

<h1>Port Security</h1>
<div class="subtitle">
    Поиск сетевого устройства по MAC-адресу
</div>

<form method="post">
    <select name="site" required>
        <option value="ZH" {% if site == "ZH" %}selected{% endif %}>
            Житная
        </option>
        <option value="DM" {% if site == "DM" %}selected{% endif %}>
            Дмитровка
        </option>
        <option value="NR" {% if site == "NR" %}selected{% endif %}>
            Нарвская
        </option>
    </select>

    <input
        name="mac"
        value="{{ mac }}"
        placeholder="MAC или последние четыре символа"
        autocomplete="off"
        required
    >

    <button type="submit">Найти</button>
</form>

{% if error %}
{% endif %}

{% if searched and not error %}
<table>
<thead>
<tr>
    <th>Коммутатор</th>
    <th>IP</th>
    <th>VLAN</th>
    <th>MAC</th>
    <th>Тип</th>
    <th>Порт</th>
    <th>Blackhole</th>
</tr>
</thead>

<tbody>
{% for row in rows %}
<tr>
    <td>
        {% if row["status"] %}
        {% elif row["is_blackholed"] %}
            <span class="bad">Да</span>
        {% else %}
            <span class="good">Нет</span>
        {% endif %}
    </td>
</tr>
{% endfor %}
</tbody>
</table>
{% endif %}

</div>
</body>
</html>
"""


def validate_mac(value):
    compact = re.sub(r"[^0-9a-f]", "", value.lower())

    if len(compact) not in (4, 12):
        raise ValueError(
            "Введите полный MAC или последние четыре символа."
        )


def build_row(device, line=None, status=""):
    vlan = "—"
    found_mac = "—"
    entry_type = "—"
    port = "—"

    if line:
        parts = line.split()

        if len(parts) >= 4:
            vlan = parts[0]
            found_mac = parts[1]
            entry_type = parts[2]
            port = parts[-1]
        else:
            found_mac = line

    return {
        "switch": device.get("switch", "—"),
        "host": device.get("host", "—"),
        "vlan": vlan,
        "mac": found_mac,
        "entry_type": entry_type,
        "port": port,
        "is_blackholed": bool(
            device.get("is_blackholed", False)
        ),
        "status": status,
    }


@app.route("/", methods=["GET", "POST"])
def index():
    site = "DM"
    mac = ""
    searched = False
    error = ""
    rows = []
    result_file = None

    if request.method == "POST":
        searched = True
        site = request.form.get("site", "DM").upper()
        mac = request.form.get("mac", "").strip()

        try:
            if site not in {"ZH", "DM", "NR"}:
                raise ValueError("Некорректная площадка.")

            validate_mac(mac)
            RUNTIME.mkdir(parents=True, exist_ok=True)

            request_id = uuid.uuid4().hex
            result_file = RUNTIME / (request_id + ".json")

            extra_vars = json.dumps(
                {
                    "site": site,
                    "mac_address": mac,
                    "result_file": str(result_file),
                }
            )

            environment = os.environ.copy()
            environment["ANSIBLE_CONFIG"] = str(
                ANSIBLE_CONFIG
            )

            process = subprocess.run(
                [
                    "/usr/bin/ansible-playbook",
                    "-i",
                    str(INVENTORY),
                    str(PLAYBOOK),
                    "--extra-vars",
                    extra_vars,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                timeout=240,
                env=environment,
            )

            if not result_file.exists():
                diagnostic = (
                    process.stderr.strip()
                    or process.stdout.strip()
                    or "Ansible не создал результат."
                )
                raise RuntimeError(diagnostic)

            devices = json.loads(
                result_file.read_text(encoding="utf-8")
            )

            for device in devices:
                if not device.get("ok", False):
                    rows.append(
                        build_row(
                            device,
                            status=device.get(
                                "error",
                                "Ошибка подключения",
                            ),
                        )
                    )
                    continue

                entries = device.get("mac_entries") or []

                if not entries:
                    rows.append(
                        build_row(
                            device,
                            status="MAC не найден",
                        )
                    )
                    continue

                for line in entries:
                    rows.append(
                        build_row(device, line=line)
                    )

        except subprocess.TimeoutExpired:
            error = (
                "Превышено время ожидания ответа "
                "коммутатора."
            )
        except Exception as exc:
            error = str(exc)
        finally:
            if result_file is not None:
                for path in RUNTIME.glob(
                    result_file.stem + "*.json"
                ):
                    try:
                        path.unlink()
                    except OSError:
                        pass

    return render_template_string(
        PAGE,
        site=site,
        mac=mac,
        searched=searched,
        error=error,
        rows=rows,
    )


if __name__ == "__main__":
    RUNTIME.mkdir(parents=True, exist_ok=True)

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False,
    )
