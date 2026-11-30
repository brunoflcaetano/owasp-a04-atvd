# Seminário OWASP Top 10:2025 — A04: Cryptographic Failures (Falhas Criptográficas)

Repositório da demonstração prática da disciplina de **Segurança e Auditoria de Sistemas (IFPR)**.

## Sobre o Projeto

Esta aplicação web em **Python (Flask + SQLite)** demonstra, no formato **"Antes e Depois"**, uma das falhas criptográficas mais críticas e exploradas do mercado: o armazenamento inseguro de senhas utilizando algoritmos de hash rápidos e sem *Salt* (**MD5** — `CWE-327` e `CWE-759`), e como corrigi-la utilizando **Argon2id** (`CWE-916`), o algoritmo vencedor da *Password Hashing Competition* e recomendado pela OWASP.

A aplicação possui duas telas principais:
1. **Tela 1 (`/` — Cadastro e Login):** Permite cadastrar usuários e fazer login alternando entre o **Modo Vulnerável (MD5)** e o **Modo Corrigido (Argon2id)**.
2. **Tela 2 (`/banco` — Visão do Banco de Dados):** Exibe em tempo real a tabela `usuarios` do SQLite, permitindo comparar os hashes gerados (mostrando que duas senhas iguais em MD5 ficam idênticas no banco, enquanto no Argon2id ficam completamente diferentes graças ao *Salt* aleatório).

---

## Como Executar o Ambiente

### 1. Pré-requisitos
* Python 3.9 ou superior instalado.

### 2. Instalar as dependências
No terminal, dentro da pasta do projeto, execute:

```bash
pip install -r requirements.txt
```

### 3. Iniciar a aplicação Web
```bash
python app.py
```

Acesse no navegador:
* **Tela de Cadastro e Login:** `http://127.0.0.1:5000`
* **Tela do Banco de Dados:** `http://127.0.0.1:5000/banco`

---

## Como Reproduzir o Ataque (Passo a Passo)

1. Acesse `http://127.0.0.1:5000/banco` e clique no botão amarelo **"⚡ Popular Dados de Exemplo"** (ou cadastre usuários manualmente na tela inicial nos modos Vulnerável e Corrigido).
2. Observe na tabela do banco de dados:
   * Os usuários `admin_empresa` e `joao.silva` possuem a mesma senha (`123456`) e foram salvos com **MD5 sem Salt**. Ambos geraram o exato mesmo hash: `e10adc3949ba59abbe56e057f20f883e`.
   * Os usuários `admin_seguro` e `joao_seguro` também possuem a senha `123456`, mas foram salvos com **Argon2id**. Seus hashes são totalmente diferentes e incluem os parâmetros de memória (`m=65536`), tempo (`t=3`) e o *Salt* aleatório embutido.
3. Para simular o ataque após um vazamento do banco de dados, execute em outro terminal:

```bash
python ataque_cracker.py
```

*(Opcional — Uso com **Hashcat**)*: Ao abrir a tela `/banco`, o sistema exporta automaticamente os hashes MD5 para o arquivo `hashes_vazados_md5.txt`. Você pode quebrá-los diretamente no Hashcat com o comando:

```bash
hashcat -m 0 -a 0 hashes_vazados_md5.txt wordlist.txt --potfile-disable
```

---

## O que foi alterado na Correção ("Antes vs Depois")

### Antes (Código Vulnerável em `app.py`)
Utilizava `hashlib.md5()` diretamente sobre a senha:
```python
def gerar_hash_vulneravel(senha: str) -> str:
    # ERRO: MD5 é um algoritmo rápido projetado para integridade, não para senhas.
    # Não possui Salt e permite bilhões de tentativas por segundo em GPUs.
    return hashlib.md5(senha.encode("utf-8")).hexdigest()
```

### Depois (Código Corrigido em `app.py`)
Substituído pela biblioteca `argon2-cffi` utilizando a variante **Argon2id** com custo de memória (*Memory-Hard*):
```python
from argon2 import PasswordHasher

ph = PasswordHasher(
    time_cost=3,       # 3 iterações
    memory_cost=65536, # Exige 64 MB de RAM por tentativa (neutraliza GPUs)
    parallelism=4      # 4 threads
)

def gerar_hash_seguro(senha: str) -> str:
    # CORREÇÃO: Gera um Salt criptograficamente seguro de 16 bytes automaticamente
    # e aplica alto custo de memória e CPU.
    return ph.hash(senha)
```
