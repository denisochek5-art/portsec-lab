# PortSec Lab

![Python](https://img.shields.io/badge/Python-3.x-3776AB?logo=python&logoColor=white)
![Ansible](https://img.shields.io/badge/Ansible-Automation-EE0000?logo=ansible&logoColor=white)
![Vendors](https://img.shields.io/badge/Vendors-Cisco%20%7C%20Huawei%20%7C%20Extreme-0A66C2)
![Security](https://img.shields.io/badge/Secret%20Scanning-Enabled-2EA44F?logo=github)

Платформа автоматизации управления **Port Security**, трассировки конечных устройств и построения интерактивной карты коммутаторов в мультивендорных корпоративных сетях (**Cisco**, **Huawei**, **Extreme Networks**).

---

![PortSec Lab Demo](docs/screenshots/demo-preview.png)

## Зачем создан проект

В гетерогенной сети с десятками коммутаторов разных вендоров ручной поиск порта по MAC/IP, очистка sticky MAC и аудит топологии через CLI отнимают много времени и повышают риск операторских ошибок. **PortSec Lab** объединяет Ansible-автоматизацию, SNMPv3/LLDP-дискавери и веб-интерфейс в единый инструмент для повседневных задач сетевого инженера.

## Ключевые возможности

- **Мультивендорное управление Port Security:** единый сценарий работы с портами доступа, проверкой состояния и управлением sticky MAC-адресами на оборудовании Cisco, Huawei и Extreme.
- **Трассировка пути (Trace Radar):** поиск конечного устройства и отслеживание маршрута от ядра сети до конкретного порта доступа (`trace_radar_path.py`).
- **Обнаружение топологии (LLDP + SNMPv3):** автоматический сбор информации о соседях и гибридный опрос коммутаторов (`switch_map_discovery.py`, `switch_map_snmpv3.py`).
- **Интерактивная карта сети (Switch Map / Nexus Control):** визуализация узлов, аплинков и топологии с веб-интерфейсом и клиентским редактором (`switch_map_feature.py`, `nexus_control_feature.py`).
- **Безопасность и изоляция секретов:** учётные данные, SSH-профили, инвентарь и зашифрованные переменные Ansible Vault исключены из репозитория через `.gitignore`; демонстрационные фикстуры используют исключительно тестовые подсети RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`) и зарезервированные MAC-адреса.

## Структура проекта

    portsec-lab/
    ├── ansible/
    │   ├── playbooks/               # Плейбуки для работы с сетевым оборудованием
    │   ├── scripts/                 # CLI-модули и вспомогательные скрипты (switch_map_cli.py и др.)
    │   └── vars/                    # Локальные переменные и Vault-файлы (исключены из Git)
    ├── backend/
    │   ├── portsec_app.py           # Основное веб-приложение и API
    │   ├── switch_map_discovery.py  # Обнаружение топологии и соседей (LLDP)
    │   ├── switch_map_feature.py    # Логика карты коммутаторов и связей
    │   ├── switch_map_snmpv3.py     # Модуль опроса по SNMPv3
    │   ├── trace_radar_path.py      # Трассировка пути устройства по сети
    │   ├── nexus_control_feature.py # Управление картой и профилями оборудования
    │   ├── nexus_control_assets/    # Фронтенд-модули интерактивного атласа
    │   └── static/                  # Веб-интерфейс и демо-превью
    └── config/
        └── nexus_control/           # Конфигурация и локальные профили (исключены из Git)

## Подготовка локального окружения

Репозиторий опубликован в очищенном виде без боевых адресов, ключей и инвентаря. Для развёртывания в собственной тестовой среде:

1. Клонируйте репозиторий: `git clone https://github.com/denisochek5-art/portsec-lab.git && cd portsec-lab`
2. Создайте локальный инвентарь в `ansible/inventory/` и переменные подключения в `ansible/vars/` (они уже добавлены в `.gitignore` и не попадут в коммиты).
3. Для безопасного хранения учётных данных используйте **Ansible Vault** и локальные SSH-профили в `config/nexus_control/`.

## Стек технологий

- **Backend & CLI:** Python 3, многопоточный опрос сетевых устройств, SNMPv3, SSH
- **Automation:** Ansible (плейбуки, мультивендорные сценарии, Ansible Vault)
- **Frontend:** HTML5, CSS3, JavaScript (интерактивная визуализация топологии и интерфейсы управления)
- **Networking:** Cisco IOS/NX-OS, Huawei VRP, Extreme EXOS, LLDP, VLAN, Port Security / Sticky MAC