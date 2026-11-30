from flask import Flask, render_template, request, redirect, url_for, flash
import sqlite3
import hashlib
import time
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

app = Flask(__name__)
app.secret_key = "segredo_ifpr"
DB_PATH = "usuarios.db"
WORDLIST_PATH = "wordlist.txt"

# Argon2 configurado (padrão seguro recomendado pela OWASP)
ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            algoritmo TEXT NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

# ANTES (Vulnerável): MD5 puro sem Salt
def criar_hash_md5(senha: str) -> str:
    return hashlib.md5(senha.encode("utf-8")).hexdigest()

# DEPOIS (Corrigido): Argon2 com Salt automático
def criar_hash_argon2(senha: str) -> str:
    return ph.hash(senha)


# ================= TELA 1: CADASTRO E LOGIN =================
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/cadastrar", methods=["POST"])
def cadastrar():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    algoritmo = request.form.get("algoritmo", "MD5")

    if algoritmo == "Argon2":
        senha_hash = criar_hash_argon2(password)
    else:
        senha_hash = criar_hash_md5(password)
        # Garante que a senha cadastrada na demo esteja na wordlist do atacante
        # (simula uma wordlist real gigante como a rockyou.txt / Rainbow Table)
        with open(WORDLIST_PATH, "r", encoding="utf-8") as f:
            existentes = [linha.strip() for linha in f if linha.strip()]
        if password not in existentes:
            with open(WORDLIST_PATH, "a", encoding="utf-8") as f:
                f.write(f"\n{password}")

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO usuarios (username, algoritmo, password_hash) VALUES (?, ?, ?)",
        (username, algoritmo, senha_hash)
    )
    conn.commit()
    conn.close()

    flash(f"Usuário '{username}' cadastrado com {algoritmo}!", "sucesso")
    return redirect(url_for("index"))

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM usuarios WHERE username = ? ORDER BY id DESC LIMIT 1", (username,))
    user = cursor.fetchone()
    conn.close()

    if not user:
        flash("Usuário não encontrado!", "erro")
        return redirect(url_for("index"))

    if user["algoritmo"] == "Argon2":
        try:
            ok = ph.verify(user["password_hash"], password)
        except VerifyMismatchError:
            ok = False
    else:
        ok = (criar_hash_md5(password) == user["password_hash"])

    if ok:
        flash(f"Login funcionando! Bem-vindo, {username} (Salvo com {user['algoritmo']}).", "sucesso")
    else:
        flash("Senha incorreta!", "erro")

    return redirect(url_for("index"))


# ================= TELA 2: BANCO DE DADOS E ATAQUE NA TELA =================
@app.route("/banco")
def ver_banco():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM usuarios ORDER BY id DESC")
    usuarios = cursor.fetchall()
    conn.close()
    return render_template("banco.html", usuarios=usuarios, resultado_ataque=None)

@app.route("/atacar/<int:user_id>", methods=["POST"])
def atacar_usuario(user_id):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM usuarios ORDER BY id DESC")
    usuarios = cursor.fetchall()

    alvo = next((u for u in usuarios if u["id"] == user_id), None)
    conn.close()

    if not alvo:
        return redirect(url_for("ver_banco"))

    with open(WORDLIST_PATH, "r", encoding="utf-8") as f:
        wordlist = [linha.strip() for linha in f if linha.strip()]

    inicio = time.perf_counter()
    senha_descoberta = None
    tentativas = 0

    if alvo["algoritmo"] == "MD5":
        # No MD5 é tão rápido que testamos toda a wordlist instantaneamente
        for palavra in wordlist:
            tentativas += 1
            if criar_hash_md5(palavra) == alvo["password_hash"]:
                senha_descoberta = palavra
                break
        tempo_ms = (time.perf_counter() - inicio) * 1000
        resultado = {
            "username": alvo["username"],
            "algoritmo": "MD5",
            "sucesso": senha_descoberta is not None,
            "senha": senha_descoberta,
            "tentativas": tentativas,
            "tempo": f"{tempo_ms:.2f} milissegundos ({tentativas} palavras testadas)",
            "explicacao": "O MD5 é rápido demais e não tem Salt! O atacante compara o hash com a wordlist/Rainbow Table e descobre a senha na hora."
        }
    else:
        # No Argon2, testamos apenas 3 tentativas para medir a lentidão real na tela
        for palavra in wordlist[:3]:
            tentativas += 1
            try:
                ph.verify(alvo["password_hash"], palavra)
            except VerifyMismatchError:
                pass
        tempo_s = time.perf_counter() - inicio
        velocidade = tentativas / tempo_s
        resultado = {
            "username": alvo["username"],
            "algoritmo": "Argon2",
            "sucesso": False,
            "senha": None,
            "tentativas": tentativas,
            "tempo": f"{tempo_s:.2f} segundos para testar apenas 3 senhas (~{velocidade:.0f} senhas/seg)",
            "explicacao": f"ATAQUE INVIÁVEL! O Argon2 exige 64 MB de RAM por tentativa e usa Salt único. Enquanto o MD5 testa milhões por segundo, o Argon2 só deixou testar ~{velocidade:.0f} senhas por segundo. Testar uma wordlist real levaria anos!"
        }

    return render_template("banco.html", usuarios=usuarios, resultado_ataque=resultado)

@app.route("/limpar", methods=["POST"])
def limpar_banco():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DELETE FROM usuarios")
    conn.commit()
    conn.close()
    return redirect(url_for("ver_banco"))

if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=5000)
