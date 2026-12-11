# Маршрутизация direct

[Инструкция и назначение файлов](../../Templates/Routing-%28RU-Direct%29/readme.md).

[Полный ASN-отчёт с подсетями и доменами](../readme.md).

### Группы сервисов (`ruleTag`)

В итоговых IP- и доменных правилах поддомены объединяются под регистрируемым доменом: `lk.megafon.ru` и `spb.megafon.ru` → `megafon.ru`. Для государственных сервисов действует общая группа `gov.ru`. Public Suffix List хранится в `config/public_suffix_list.dat`, поэтому разные сайты в `co.uk` или `github.io` не смешиваются. Меняются имена групп; для доменов дополнительно схлопываются sibling/registrable `domain:` родители (≥2 наблюдаемых хоста). ASN-исключённые имена отфильтровываются до схлопывания и не попадают в observations; invent parent при этом не смотрит на `excluded_domains`. Подсети и исходная привязка в `state/sources.json` сохраняются. ASN и ручные группы без доменных имён не переименовываются.

`sites.txt` — Chromium + DNS. `domains.txt` — только DNS/BGP (без браузера). Ручные обобщения — `domains-manual.txt`; ручные CIDR — `ip-manual.txt`. `torrent.txt` — Dest `/32` torrentBlocked → `ruleTag: torrent` / DIRECT (IP, не domain).
