# Маршрутизация direct

[Инструкция и назначение файлов](../../Templates/Routing-%28RU-Direct%29/readme.md).

[Полный ASN-отчёт с подсетями и доменами](../readme.md).

### Группы сервисов (`ruleTag`)

В итоговых IP- и доменных правилах поддомены объединяются под регистрируемым доменом: `lk.megafon.ru` и `spb.megafon.ru` → `megafon.ru`. Для государственных сервисов действует общая группа `gov.ru`. Public Suffix List хранится в `config/public_suffix_list.dat`, поэтому разные сайты в `co.uk` или `github.io` не смешиваются. Меняются имена групп; для доменов дополнительно схлопываются sibling/registrable `domain:` родители (≥2 наблюдаемых хоста). ASN-исключённые имена отфильтровываются до схлопывания и не попадают в observations. Invent может покрыть исключённого потомка, но не публикует `domain:`/`full:` для хоста, который сам есть в `excluded_domains`. После invent публикация убирает `full:`, которые уже покрыты изобретённым `domain:`. Подсети и исходная привязка в `state/sources.json` сохраняются. ASN и ручные группы без доменных имён не переименовываются.

`sites.txt` — Chromium + DNS. `domains.txt` — только DNS/BGP (без браузера). Ручные обобщения — `domains-manual.txt`; ручные CIDR — `ip-manual.txt`. `torrent.txt` — Dest `/32` torrentBlocked → `ruleTag: torrent` / DIRECT (IP, не domain).

В [config/prefix-limits.txt](config/prefix-limits.txt) можно задать минимальную длину IPv4-префикса для конкретного origin ASN. Например, при `AS3356 /24` генератор для DNS-адреса `4.1.2.3` внутри BGP-анонса `4.0.0.0/9` добавит `4.1.2.0/24`. Если BGP уже вернул более узкий префикс, генератор сохранит его.
