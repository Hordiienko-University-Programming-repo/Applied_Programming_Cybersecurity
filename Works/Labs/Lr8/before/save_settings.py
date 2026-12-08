import os


def main():
    filename = "settings.ini"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(filename, flags, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as settings:
        settings.write("[report]\nformat = text\n")

    os.chmod(filename, 0o660)
    print(f"Створено {filename}")


if __name__ == "__main__":
    main()
