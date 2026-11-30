import sqlite3
import hashlib
import time
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

DB_PATH = "usuarios.db"
WORDLIST_PATH = "wordlist.txt"

ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)

def carregar_wordlist():
    with open(WORDLIST_PATH, "r", encoding="utf-8") as f:
        return [linha.strip() for linha in f if linha.strip()]

def main():
    print("=" * 72)
    print("DEMONSTRAÇÃO DE ATAQUE (WORDLIST): MD5 vs ARGON2ID - OWASP A04:2025")
    print("=" * 72)

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM usuarios ORDER BY id ASC")
    usuarios = cursor.fetchall()
    conn.close()

    if not usuarios:
        print("\n[!] O banco de dados está vazio! Cadastre usuários ou clique em 'Popular Dados de Exemplo' na tela /banco.")
        return

    palavras = carregar_wordlist()
    print(f"[*] Wordlist carregada com {len(palavras)} senhas comuns.")

    # 1. Ataque contra os usuários em MD5
    usuarios_md5 = [u for u in usuarios if u["modo"] == "vulneravel"]
    print("\n" + "-" * 72)
    print(f"FASE 1: Atacando {len(usuarios_md5)} conta(s) armazenadas com MD5 (Sem Salt)...")
    print("-" * 72)

    inicio_md5 = time.perf_counter()
    for u in usuarios_md5:
        alvo_hash = u["password_hash"]
        quebrada = None
        tentativas = 0
        for tentativa in palavras:
            tentativas += 1
            if hashlib.md5(tentativa.encode("utf-8")).hexdigest() == alvo_hash:
                quebrada = tentativa
                break
        if quebrada:
            print(f"  [QUEBRADA!] Usuário: {u['username']:<15} | Hash: {alvo_hash} -> Senha: '{quebrada}' ({tentativas} tentativas)")
        else:
            print(f"  [NÃO ACHOU] Usuário: {u['username']:<15} | Hash: {alvo_hash}")
    tempo_md5 = time.perf_counter() - inicio_md5
    print(f"\n⏱️ Tempo total para atacar os hashes MD5: {tempo_md5 * 1000:.2f} milissegundos!")

    # 2. Benchmark de velocidade: quantos hashes por segundo cada um faz?
    print("\n" + "-" * 72)
    print("⚖️ FASE 2: Comparativo de Custo Computacional (Por que Argon2id inviabiliza o ataque?)")
    print("-" * 72)

    # Mede 50.000 hashes MD5
    t0 = time.perf_counter()
    for _ in range(50000):
        hashlib.md5(b"teste123").hexdigest()
    dt_md5 = time.perf_counter() - t0
    taxa_md5 = int(50000 / dt_md5)

    # Mede 5 hashes Argon2id (64 MB RAM cada)
    hash_exemplo_argon = ph.hash("teste123")
    t1 = time.perf_counter()
    for _ in range(5):
        try:
            ph.verify(hash_exemplo_argon, "errada")
        except VerifyMismatchError:
            pass
    dt_argon = time.perf_counter() - t1
    taxa_argon = 5 / dt_argon

    print(f"  • Velocidade MD5 (1 núcleo CPU):      ~{taxa_md5:,} tentativas/segundo (Em GPU no Hashcat: >20.000.000.000/s!)")
    print(f"  • Velocidade Argon2id (64MB RAM):     ~{taxa_argon:.1f} tentativas/segundo")
    print(f"  • Diferença de resistência na CPU:    Argon2id é ~{int(taxa_md5 / taxa_argon):,}x mais lento para o atacante!")
    print("\nConclusão: Com Argon2id + Salt único, ataques de força bruta e Rainbow Tables tornam-se matematicamente inviáveis.")
    print("=" * 72)

if __name__ == "__main__":
    main()
