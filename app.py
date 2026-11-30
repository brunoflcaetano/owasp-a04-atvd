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

#  ANTES (Vulnerável): MD5 puro sem Salt
def criar_hash_md5(senha: str) -> str:
    return hashlib.md5(senha.encode("utf-8")).hexdigest()

#  DEPOIS (Corrigido): Argon2 com Salt automático
def criar_hash_argon2(senha: str) -> str:
    return ph.hash(senha)

def ler_wordlist():
    with open(WORDLIST_PATH, "r", encoding="utf-8") as f:
        return [linha.strip() for linha in f if linha.strip()]


# ================= TELA 1: CADASTRO E LOGIN =================
@app.route("/")
def index():
    wordlist = ler_wordlist()
    return render_template("index.html", wordlist=wordlist)

@app.route("/cadastrar", methods=["POST"])
def cadastrar():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    algoritmo = request.form.get("algoritmo", "MD5")

    if algoritmo == "Argon2":
        senha_hash = criar_hash_argon2(password)
    else:
        # 100% REAL: Apenas gera o hash MD5, sem alterar a wordlist!
        senha_hash = criar_hash_md5(password)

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

    wordlist = ler_wordlist()
    inicio = time.perf_counter()
    senha_descoberta = None
    tentativas = 0

    if alvo["algoritmo"] == "MD5":
        # Ataque 100% real: testa palavra por palavra da wordlist.txt
        for palavra in wordlist:
            tentativas += 1
            if criar_hash_md5(palavra) == alvo["password_hash"]:
                senha_descoberta = palavra
                break
        tempo_ms = (time.perf_counter() - inicio) * 1000

        if senha_descoberta:
            resultado = {
                "status": "quebrada",
                "username": alvo["username"],
                "algoritmo": "MD5",
                "senha": senha_descoberta,
                "tentativas": tentativas,
                "tempo": f"{tempo_ms:.2f} milissegundos (encontrada na tentativa nº {tentativas} de {len(wordlist)})",
                "explicacao": "A senha estava na wordlist.txt! Como o MD5 é extremamente rápido e não tem Salt, o atacante testou a lista em uma fração de milissegundo e descobriu a senha."
            }
        else:
            resultado = {
                "status": "nao_estava_na_lista",
                "username": alvo["username"],
                "algoritmo": "MD5",
                "senha": None,
                "tentativas": tentativas,
                "tempo": f"{tempo_ms:.2f} milissegundos (testou todas as {len(wordlist)} palavras da wordlist.txt)",
                "explicacao": f"Repare na velocidade: o MD5 deixou testar todas as {len(wordlist)} palavras da nossa wordlist.txt em apenas {tempo_ms:.2f} ms! Ela só não foi descoberta porque essa senha específica não está escrita dentro do arquivo wordlist.txt (em um ataque real com o Hashcat e a lista rockyou.txt de 14 milhões de senhas, levaria menos de 1 segundo)."
            }
    else:
        # No Argon2, testamos 3 tentativas reais para medir o custo de hardware
        for palavra in wordlist[:3]:
            tentativas += 1
            try:
                ph.verify(alvo["password_hash"], palavra)
            except VerifyMismatchError:
                pass
        tempo_s = time.perf_counter() - inicio
        velocidade = tentativas / tempo_s
        resultado = {
            "status": "protegido_argon2",
            "username": alvo["username"],
            "algoritmo": "Argon2",
            "senha": None,
            "tentativas": tentativas,
            "tempo": f"{tempo_s:.2f} segundos só para testar 3 palavras (~{velocidade:.0f} senhas/segundo)",
            "explicacao": f"Mesmo que a senha esteja na wordlist, o Argon2 exige 64 MB de memória RAM por tentativa e adiciona um Salt único. Enquanto o MD5 testa milhões por segundo, o Argon2 só permite testar ~{velocidade:.0f} por segundo, tornando o ataque com wordlists grandes inviável!"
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
