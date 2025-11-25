import base64
import ctypes
import getpass
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:  # auto-install dependency
    print("Instalando dependências necessárias...")
    subprocess.check_call([sys.executable, "-m", "pip", "install", "cryptography"])
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from hashlib import pbkdf2_hmac
try:
    import msvcrt
except ImportError:
    msvcrt = None


APP_NAME = "FolderVault"
ITERATIONS = 200_000
CONFIG_DIR = Path(os.getenv("LOCALAPPDATA", Path.home())) / APP_NAME
CONFIG_FILE = CONFIG_DIR / "vault_config.json"
VAULT_FILE = CONFIG_DIR / "vault.bin"
MAGIC = b"FVLT001"
VERSION = 1
CHUNK_SIZE = 1024 * 1024  # 1 MB


def ensure_storage_dir() -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    try:
        FILE_ATTRIBUTE_HIDDEN = 0x2
        FILE_ATTRIBUTE_SYSTEM = 0x4
        ctypes.windll.kernel32.SetFileAttributesW(str(CONFIG_DIR), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)
    except Exception:
        pass


def load_config() -> dict:
    if CONFIG_FILE.exists():
        with CONFIG_FILE.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    return {}


def save_config(config: dict) -> None:
    with CONFIG_FILE.open("w", encoding="utf-8") as fh:
        json.dump(config, fh, indent=2)


def reset_storage() -> None:
    if CONFIG_DIR.exists():
        shutil.rmtree(CONFIG_DIR, ignore_errors=True)
    print("Dados do cofre apagados.")


def full_reset_flow(config: dict) -> None:
    print("=== Reset total do cofre ===")
    if config.get("password_hash"):
        require_password(config)
    confirm = input('Escreva "sim tenho a certeza" para confirmar: ').strip().lower()
    if confirm != "sim tenho a certeza":
        print("Reset cancelado.")
        return
    print("A apagar todos os dados...")
    steps = 20
    for step in range(steps + 1):
        pct = int((step / steps) * 100)
        bar_fill = "#" * step
        bar_empty = "-" * (steps - step)
        print(f"\r[{bar_fill}{bar_empty}] {pct}%", end="", flush=True)
        time.sleep(0.05)
    print()
    reset_storage()
    config.clear()
    print("Dados apagados. Vamos criar uma nova password.")
    initial_setup(config)


def generate_salt() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")


def derive_bytes(password: str, salt_b64: str, length: int) -> bytes:
    salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
    return pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS, dklen=length)


def password_hash(password: str, config: dict) -> str:
    if "hash_salt" not in config:
        config["hash_salt"] = generate_salt()
    hashed = derive_bytes(password, config["hash_salt"], 32)
    return hashed.hex()


def build_key(password: str, config: dict) -> bytes:
    if "key_salt" not in config:
        config["key_salt"] = generate_salt()
    return derive_bytes(password, config["key_salt"], 32)


def visible_input(prompt: str) -> str:
    return input(prompt)


def masked_input(prompt: str) -> str:
    if msvcrt is None:
        return getpass.getpass(prompt)
    print(prompt, end="", flush=True)
    buffer = []
    while True:
        ch = msvcrt.getch()
        if ch in (b"\r", b"\n"):
            print()
            break
        if ch == b"\x03":
            raise KeyboardInterrupt
        if ch == b"\x08":
            if buffer:
                buffer.pop()
                print("\b \b", end="", flush=True)
            continue
        if ch in (b"\x00", b"\xe0"):
            msvcrt.getch()
            continue
        try:
            decoded = ch.decode("utf-8")
        except UnicodeDecodeError:
            continue
        buffer.append(decoded)
        print("*", end="", flush=True)
    return "".join(buffer)


def require_password(config: dict) -> str:
    for attempt in range(5):
        supplied = masked_input("Introduza a password mestre: ")
        print("******")
        if password_hash(supplied, config) == config.get("password_hash"):
            return supplied
        print("Password inválida.")
    print("Demasiadas tentativas falhadas.")
    sys.exit(1)


def initial_setup(config: dict) -> None:
    print("=== Primeira configuração ===")
    while True:
        pwd = visible_input("Defina password mestre (visível): ")
        confirm = visible_input("Confirme a password (visível): ")
        if not pwd:
            print("A password não pode estar vazia.")
        elif pwd != confirm:
            print("As passwords não coincidem.")
        else:
            config["password_hash"] = password_hash(pwd, config)
            save_config(config)
            print("Password definida.")
            break


def create_archive(source: Path) -> Path:
    temp_fd, temp_path = tempfile.mkstemp(suffix=".tar.gz")
    os.close(temp_fd)
    with tarfile.open(temp_path, "w:gz") as tar:
        tar.add(source, arcname=source.name)
    return Path(temp_path)


def extract_archive(archive_path: Path, destination: Path) -> None:
    with tarfile.open(archive_path, "r:gz") as tar:
        tar.extractall(destination)


def encrypt_archive(archive_path: Path, password: str, config: dict) -> None:
    key = build_key(password, config)
    nonce = os.urandom(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce))
    encryptor = cipher.encryptor()

    with archive_path.open("rb") as plain, tempfile.NamedTemporaryFile(delete=False) as tmp_cipher:
        tmp_cipher_path = Path(tmp_cipher.name)
        while True:
            chunk = plain.read(CHUNK_SIZE)
            if not chunk:
                break
            tmp_cipher.write(encryptor.update(chunk))
        tmp_cipher.write(encryptor.finalize())

    tag = encryptor.tag
    with VAULT_FILE.open("wb") as out, tmp_cipher_path.open("rb") as cipher_in:
        out.write(MAGIC)
        out.write(bytes([VERSION]))
        out.write(nonce)
        out.write(tag)
        shutil.copyfileobj(cipher_in, out, CHUNK_SIZE)
    tmp_cipher_path.unlink(missing_ok=True)


def decrypt_vault_to_archive(password: str, config: dict) -> Path:
    if not VAULT_FILE.exists():
        raise FileNotFoundError("Não existe cofre.")
    with VAULT_FILE.open("rb") as fh:
        header = fh.read(len(MAGIC) + 1 + 12 + 16)
        if len(header) < len(MAGIC) + 29:
            raise ValueError("Ficheiro inválido.")
        magic = header[: len(MAGIC)]
        version = header[len(MAGIC)]
        if magic != MAGIC or version != VERSION:
            raise ValueError("Formato desconhecido.")
        nonce = header[len(MAGIC) + 1 : len(MAGIC) + 13]
        tag = header[len(MAGIC) + 13 :]

        key = build_key(password, config)
        cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag))
        decryptor = cipher.decryptor()

        temp_fd, temp_path = tempfile.mkstemp(suffix=".tar.gz")
        os.close(temp_fd)
        with open(temp_path, "wb") as plain:
            while True:
                chunk = fh.read(CHUNK_SIZE)
                if not chunk:
                    break
                plain.write(decryptor.update(chunk))
            plain.write(decryptor.finalize())
    return Path(temp_path)


def encrypt_folder(source: Path, password: str, config: dict) -> None:
    source = source.resolve()
    if not source.exists() or not source.is_dir():
        raise ValueError("Pasta inválida.")

    archive_path = create_archive(source)
    encrypt_archive(archive_path, password, config)
    archive_path.unlink(missing_ok=True)

    config["stored_folder_name"] = source.name
    config["original_hint"] = str(source)
    save_config(config)

    delete_choice = input("Remover a pasta original? (s/N): ").strip().lower()
    if delete_choice == "s":
        shutil.rmtree(source)
        print("Pasta original removida.")


def decrypt_to_temp(password: str, config: dict) -> Path:
    archive_path = decrypt_vault_to_archive(password, config)
    temp_dir = Path(tempfile.mkdtemp(prefix="vault_view_"))
    extract_archive(archive_path, temp_dir)
    archive_path.unlink(missing_ok=True)
    return temp_dir


def open_vault(config: dict) -> None:
    if not VAULT_FILE.exists():
        print("Ainda não existe conteúdo protegido.")
        return
    password = require_password(config)
    temp_dir = decrypt_to_temp(password, config)
    print(f"Pasta temporária: {temp_dir}")
    os.startfile(temp_dir)
    input("Pressione Enter quando terminar para bloquear novamente...")
    shutil.rmtree(temp_dir, ignore_errors=True)
    print("Cofre bloqueado.")


def change_password(config: dict) -> None:
    if "password_hash" not in config:
        print("Configure uma password primeiro.")
        return

    current = require_password(config)
    archive_path = None
    if VAULT_FILE.exists():
        archive_path = decrypt_vault_to_archive(current, config)

    while True:
        new_pwd = visible_input("Nova password (visível): ")
        confirm = visible_input("Confirme (visível): ")
        if not new_pwd:
            print("Password não pode estar vazia.")
        elif new_pwd != confirm:
            print("As passwords não coincidem.")
        else:
            config["hash_salt"] = generate_salt()
            config["key_salt"] = generate_salt()
            config["password_hash"] = password_hash(new_pwd, config)
            save_config(config)
            if archive_path:
                encrypt_archive(archive_path, new_pwd, config)
                archive_path.unlink(missing_ok=True)
            print("Password atualizada.")
            break


def select_folder(config: dict) -> None:
    path = input("Indique o caminho absoluto da pasta a proteger: ").strip().strip('"')
    if not path:
        print("Caminho inválido.")
        return
    folder = Path(path)
    password = require_password(config)
    try:
        encrypt_folder(folder, password, config)
        print("Pasta protegida com sucesso.")
    except Exception as exc:
        print(f"Erro: {exc}")


def export_vault(config: dict) -> None:
    if not VAULT_FILE.exists():
        print("Não existe cofre para exportar.")
        return
    destination = input("Destino do ficheiro (ex: D:\\vault.sec): ").strip().strip('"')
    if not destination:
        print("Destino inválido.")
        return
    password = require_password(config)
    # simples verificação para garantir password correta
    build_key(password, config)
    shutil.copy2(VAULT_FILE, destination)
    print(f"Cofre copiado para {destination}.")


def show_menu(config: dict) -> None:
    while True:
        print("\n=== Folder Vault ===")
        print("1) Abrir pasta protegida")
        print("2) Mudar password")
        print("3) Selecionar nova pasta para guardar")
        print("4) Exportar cofre")
        print("5) Sair")
        print("6) Reset total (apagar tudo)")
        choice = input("Escolha: ").strip()
        if choice == "1":
            open_vault(config)
        elif choice == "2":
            change_password(config)
        elif choice == "3":
            select_folder(config)
        elif choice == "4":
            export_vault(config)
        elif choice == "5":
            print("Até já.")
            break
        elif choice == "6":
            full_reset_flow(config)
        else:
            print("Opção inválida.")


def main() -> None:
    ensure_storage_dir()
    config = load_config()
    if "password_hash" not in config:
        initial_setup(config)
    else:
        print("Autenticação necessária para aceder ao menu.")
        require_password(config)
    show_menu(config)


if __name__ == "__main__":
    main()

