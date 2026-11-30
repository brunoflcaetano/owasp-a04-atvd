from flask import Flask, render_template, request, redirect, url_for, flash
import sqlite3
import hashlib
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import os

app = Flask(__name__)
app.secret_key = "chave_secreta_para_flash_messages_ifpr"
DB_PATH = "usuarios.db"

# Inicializa o Argon2id (Padrão ouro recomendado pela OWASP)
ph = PasswordHasher(
    time_cost=3,      # Número de iterações
    memory_cost=65536,# 64 MB de RAM por hash (inviabiliza ataque com GPU)
    parallelism=4     # Threads
)

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            modo TEXT NOT NULL,
            algoritmo TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            criado_em TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()

# =====================================================================
# ❌ ANTES (VULNERÁVEL): CWE-327 / CWE-759 - MD5 puro sem Salt
# =====================================================================
def gerar_hash_vulneravel(senha: str) -> str:
    # ERRO CRÍTICO: MD5 é extremamente rápido e não usa Salt.
    # Duas senhas iguais geram exatamente o mesmo hash!
    return hashlib.md5(senha.encode("utf-8")).hexdigest()

def verificar_senha_vulneravel(senha_digitada: str, hash_banco: str) -> bool:
    return gerar_hash_vulneravel(senha_digitada) == hash_banco


# =====================================================================
# ✅ DEPOIS (CORRIGIDO): Argon2id com Salt aleatório e custo de memória
# =====================================================================
def gerar_hash_seguro(senha: str) -> str:
    # CORREÇÃO: Argon2id gera um Salt único automaticamente e exige
    # alto custo de memória e CPU, tornando ataques de wordlist inviáveis.
    return ph.hash(senha)

def verificar_senha_segura(senha_digitada: str, hash_banco: str) -> bool:
    try:
        return ph.verify(hash_banco, senha_digitada)
    except VerifyMismatchError:
        return False


@app.route("/")
def index():
    modo_atual = request.args.get("modo", "vulneravel")
    return render_template("index.html", modo_atual=modo_atual)


@app.route("/cadastrar", methods=["POST"])
def cadastrar():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    modo = request.form.get("modo", "vulneravel")

    if not username or not password:
        flash("Preencha usuário e senha!", "erro")
        return redirect(url_for("index", modo=modo))

    if modo == "seguro":
        password_hash = gerar_hash_seguro(password)
        algoritmo = "Argon2id (Seguro)"
    else:
        password_hash = gerar_hash_vulneravel(password)
        algoritmo = "MD5 sem Salt (Vulnerável)"

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO usuarios (username, modo, algoritmo, password_hash) VALUES (?, ?, ?, ?)",
        (username, modo, algoritmo, password_hash)
    )
    conn.commit()
    conn.close()

    flash(f"Usuário '{username}' cadastrado no modo {algoritmo}!", "sucesso")
    return redirect(url_for("index", modo=modo))


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    modo = request.form.get("modo", "vulneravel")

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute(
        "SELECT * FROM usuarios WHERE username = ? ORDER BY id DESC LIMIT 1",
        (username,)
    )
    user = cursor.fetchone()
    conn.close()

    if not user:
        flash("Usuário não encontrado!", "erro")
        return redirect(url_for("index", modo=modo))

    if user["modo"] == "seguro":
        sucesso = verificar_senha_segura(password, user["password_hash"])
    else:
        sucesso = verificar_senha_vulneravel(password, user["password_hash"])

    if sucesso:
        flash(f"Login efetuado com sucesso para '{username}' ({user['algoritmo']})!", "sucesso")
    else:
        flash("Senha incorreta!", "erro")

    return redirect(url_for("index", modo=modo))


@app.route("/banco")
def ver_banco():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM usuarios ORDER BY id DESC")
    usuarios = cursor.fetchall()
    conn.close()

    # Exporta automaticamente os hashes MD5 para um arquivo hashes_md5.txt
    # para facilitar o uso direto no Hashcat ou no script de ataque!
    with open("hashes_vazados_md5.txt", "w", encoding="utf-8") as f:
        for u in usuarios:
            if u["modo"] == "vulneravel":
                f.write(f"{u['password_hash']}\n")

    return render_template("banco.html", usuarios=usuarios)


@app.route("/limpar", methods=["POST"])
def limpar_banco():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM usuarios")
    conn.commit()
    conn.close()
    flash("Banco de dados limpo com sucesso!", "sucesso")
    return redirect(url_for("ver_banco"))


@app.route("/popular_demo", methods=["POST"])
def popular_demo():
    """Insere dados de exemplo rapidamente para a apresentação."""
    exemplos = [
        ("admin_empresa", "123456", "vulneravel"),
        ("joao.silva", "123456", "vulneravel"), # Mesma senha para mostrar que o hash MD5 fica idêntico!
        ("maria.souza", "ifpr2025", "vulneravel"),
        ("admin_seguro", "123456", "seguro"),
        ("joao_seguro", "123456", "seguro"),    # Mesma senha no Argon2 gera hashes totalmente diferentes!
    ]
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    for user, pwd, modo in exemplos:
        if modo == "seguro":
            h = gerar_hash_seguro(pwd)
            alg = "Argon2id (Seguro)"
        else:
            h = gerar_hash_vulneravel(pwd)
            alg = "MD5 sem Salt (Vulnerável)"
        cursor.execute(
            "INSERT INTO usuarios (username, modo, algoritmo, password_hash) VALUES (?, ?, ?, ?)",
            (user, modo, alg, h)
        )
    conn.commit()
    conn.close()
    flash("Usuários de demonstração inseridos! Repare nos hashes de senhas iguais.", "sucesso")
    return redirect(url_for("ver_banco"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=5000)
