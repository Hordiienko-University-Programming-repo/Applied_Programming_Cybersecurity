# ЛР №8. Аналіз та виявлення вразливостей у коді

## 1 Об’єкт перевірки

Скрипт на Python створює файл `settings.ini` з параметром `format = text`. За умовою читати й змінювати цей файл має тільки власник. Початкова версія міститься в `before/`, виправлена - в `after/`.

## 2 Виявлена проблема

Під час перевірки в Ubuntu з Python 3.14.4 Bandit 1.9.4 знайшов одне попередження `B103` (`CWE-732`) на рядку 11. Критичність середня, впевненість висока. Трасування Python показало виконання `os.chmod(filename, 0o660)`, після якого `stat` зафіксував режим `0660`.

Цей режим дає групі файла право читати й змінювати налаштування. У спільному каталозі учасники групи, які мають доступ до шляху, могли б змінити вміст файла. Для перевірки використано приватний тимчасовий каталог.

## 3 Виправлення і результат

Прибрав виклик `os.chmod`. Режим `0600` задається в `os.open` під час створення файла. Для вже створених конфігураційних файлів права слід перевірити окремо.

| Перевірка | До виправлення | Після виправлення |
| --- | --- | --- |
| Bandit | [1 попередження B103](logs/bandit-before.log) | [0 попереджень](logs/bandit-after.log) |
| Режим файла | [`0660`, читання й запис для власника та групи](logs/runtime-before.log) | [`0600`, читання й запис для власника](logs/runtime-after.log) |

Після виправлення скрипт і далі створює `settings.ini` з параметром `format = text`. Повторний запуск підтвердив, що файл створюється без прав для групи.

## 4 Повторення перевірки

Команди виконуються з каталогу `Lr8`.

```bash
python3 -m venv "$HOME/.venvs/lr8"
"$HOME/.venvs/lr8/bin/python" -m pip install bandit==1.9.4

lab_dir="$PWD"
python_prefix=$(python3 -c 'import sys; print(sys.base_prefix)')
for version in before after; do
  "$HOME/.venvs/lr8/bin/bandit" \
    --severity-level all --confidence-level all --exit-zero \
    "$version/save_settings.py"

  run_dir=$(mktemp -d) || break
  (
    cd "$run_dir" &&
    python3 -m trace --trace --ignore-dir "$python_prefix" \
      "$lab_dir/$version/save_settings.py" &&
    stat -c '%a %A %n' settings.ini &&
    cat settings.ini
  )
done
```
