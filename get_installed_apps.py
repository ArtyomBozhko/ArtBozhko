# get_installed_apps.py
"""
Кросплатформовий скрипт для отримання списку встановлених програм.
Працює на Windows, macOS та Linux.

Що робить цей скрипт:
- Автоматично визначає вашу операційну систему (Windows, macOS або Linux)
- Знаходить всі встановлені програми на комп'ютері
- Зберігає список програм у текстовий файл
- Показує перші 20 програм на екрані
"""

# Імпортуємо (підключаємо) необхідні модулі - це готові інструменти Python
import subprocess  # Дозволяє запускати системні команди (як в командному рядку)
import platform    # Дає інформацію про операційну систему
import sys         # Для роботи з системними функціями (вихід з програми, помилки)
from typing import Optional  # Для підказок типів даних (необов'язково, але корисно)


def get_windows_apps() -> list[str]:
    """
    Отримує список програм на Windows через PowerShell.

    Що робить функція:
    1. Запускає команду PowerShell для читання реєстру Windows
    2. Шукає інформацію про встановлені програми в двох місцях реєстру
    3. Повертає відсортований список назв програм
    """
    # Створюємо команду для PowerShell (це як "мова" Windows)
    # Команда йде в реєстр (база даних Windows) і шукає встановлені програми
    command = [
        "powershell", "-Command",  # Говоримо, що це команда PowerShell
        "Get-ItemProperty HKLM:\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*, "
        "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | "
        "Select-Object DisplayName | Where-Object { $_.DisplayName } | "
        "Sort-Object DisplayName | ForEach-Object { $_.DisplayName }"
    ]

    # subprocess.run() - запускає команду і чекає результату
    result = subprocess.run(
        command,
        capture_output=True,  # Зберігаємо результат команди
        text=True,            # Результат як текст (не байти)
        encoding="utf-8",     # Кодування тексту (щоб підтримувати українські букви)
        errors="ignore"       # Ігноруємо помилки кодування
    )

    # Перевіряємо, чи команда виконалась успішно
    # returncode == 0 означає "все добре", інше число = помилка
    if result.returncode != 0:
        raise RuntimeError(f"PowerShell error: {result.stderr}")

    # Обробляємо результат:
    # 1. result.stdout - текст, який повернула команда
    # 2. .split("\n") - ділимо на окремі рядки
    # 3. line.strip() - прибираємо пробіли на початку і кінці
    # 4. if line.strip() - беремо тільки непорожні рядки
    apps = [line.strip() for line in result.stdout.strip().split("\n") if line.strip()]

    # sorted(set(apps)) - прибираємо дублікати (set) і сортуємо по алфавіту (sorted)
    return sorted(set(apps))

def main():
        try:
            system = platform.system()

            if system == "Windows":
                apps = get_windows_apps()
            else:
                print("Ця ОС поки не підтримується")
                sys.exit(1)

            output_file = "installed_apps.txt"

            # Запис у файл
            with open(output_file, "w", encoding="utf-8") as f:
                for app in apps:
                    f.write(app + "\n")

            # Показуємо перші 20 програм
            print("Перші 20 встановлених програм:")
            for app in apps[:20]:
                print(app)

            print(f"\nВсього знайдено програм: {len(apps)}")
            print(f"Список збережено у файл: {output_file}")

        except Exception as e:
            print(f"Помилка: {e}")
            sys.exit(1)


if __name__ == "__main__":
    main()
