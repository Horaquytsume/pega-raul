"""
Pega Raul — processador_ocr.py
Módulo de OCR e Extração de Golpes a partir de prints (WhatsApp, bancos, redes sociais).
Extrai chaves Pix, telefones, CNPJs validados e URLs, calcula score de risco e grava no SQLite.
"""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Dict, List

from database import get_connection, init_db

try:
    import cv2
    import numpy as np
except ImportError:
    cv2 = None
    np = None

try:
    from PIL import Image, ImageOps, ImageFilter
except ImportError:
    Image = None

try:
    import pytesseract
except ImportError:
    pytesseract = None


PALAVRAS_URGENCIA = [
    "urgente", "bloqueado", "bloqueio", "taxa", "premio", "prêmio",
    "resgate", "pix", "transferencia", "transferência", "comprovante",
    "troquei de numero", "troquei de número", "empresta", "pagar hoje",
    "central de seguranca", "central de segurança", "conta suspensa",
    "clique no link", "fatura vencida", "desbloqueio", "codigo", "código",
]


def calcular_sha256(caminho: Path) -> str:
    h = hashlib.sha256()
    with open(caminho, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def validar_cpf(cpf: str) -> bool:
    nums = re.sub(r"\D", "", cpf)
    if len(nums) != 11 or nums == nums[0] * 11:
        return False
    for i in (9, 10):
        soma = sum(int(nums[j]) * ((i + 1) - j) for j in range(i))
        digito = ((soma * 10) % 11) % 10
        if digito != int(nums[i]):
            return False
    return True


def validar_cnpj(cnpj: str) -> bool:
    nums = re.sub(r"\D", "", cnpj)
    if len(nums) != 14 or nums == nums[0] * 14:
        return False
    pesos1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    pesos2 = [6] + pesos1
    for pesos, pos in ((pesos1, 12), (pesos2, 13)):
        soma = sum(int(nums[i]) * pesos[i] for i in range(len(pesos)))
        resto = soma % 11
        digito = 0 if resto < 2 else 11 - resto
        if digito != int(nums[pos]):
            return False
    return True


def extrair_texto_imagem(caminho_imagem: Path) -> str:
    if pytesseract is None or Image is None:
        raise RuntimeError(
            "Dependências de OCR ausentes. Instale com: pip install pytesseract pillow opencv-python "
            "e garanta o binário tesseract-ocr com pacote 'por'."
        )

    if cv2 is not None:
        img = cv2.imread(str(caminho_imagem))
        if img is None:
            raise ValueError(f"Não foi possível abrir a imagem: {caminho_imagem}")
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        gray = cv2.medianBlur(gray, 3)
        gray = cv2.convertScaleAbs(gray, alpha=1.4, beta=10)
        _, thresh = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
        pil_img = Image.fromarray(thresh)
    else:
        pil_img = Image.open(caminho_imagem).convert("L")
        pil_img = ImageOps.autocontrast(pil_img)
        pil_img = pil_img.filter(ImageFilter.MedianFilter(size=3))

    try:
        return pytesseract.image_to_string(pil_img, lang="por")
    except Exception:
        return pytesseract.image_to_string(pil_img)


def extrair_indicadores_texto(texto: str) -> Dict:
    texto_limpo = texto or ""
    texto_lower = texto_limpo.lower()

    # URLs
    urls = sorted(
        set(
            re.findall(
                r"(?:https?://|www\.)[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]+",
                texto_limpo,
            )
        )
    )

    # E-mails (possiveis chaves Pix)
    emails = sorted(set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", texto_limpo)))

    # Chaves Pix aleatórias (UUID/EVP)
    uuids = sorted(
        set(
            re.findall(
                r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
                texto_limpo,
            )
        )
    )

    # CNPJs validados
    candidatos_cnpj = re.findall(r"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b", texto_limpo)
    cnpjs = sorted(set(c for c in candidatos_cnpj if validar_cnpj(c)))

    # CPFs validados
    candidatos_cpf = re.findall(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b", texto_limpo)
    cpfs = sorted(set(c for c in candidatos_cpf if validar_cpf(c)))

    # Telefones brasileiros
    telefones_raw = re.findall(
        r"(?:\+?55\s?)?(?:\(?\d{2}\)?\s?)(?:9?\d{4}[-.\s]?\d{4})",
        texto_limpo,
    )
    telefones = sorted(set(t.strip() for t in telefones_raw))

    chaves_pix = sorted(set(cpfs + cnpjs + emails + uuids))

    # Cálculo de score de risco
    score = 0
    motivos: List[str] = []

    termos = [p for p in PALAVRAS_URGENCIA if p in texto_lower]
    if termos:
        score += min(len(termos) * 12, 45)
        motivos.append(f"Palavras de urgência/golpe: {', '.join(termos[:5])}")

    if urls:
        score += 25
        motivos.append(f"URL(s) detectada(s) no print ({len(urls)})")

    if chaves_pix:
        score += 20
        motivos.append(f"Chave(s) Pix identificada(s) ({len(chaves_pix)})")

    if chaves_pix and (telefones or termos):
        score += 20
        motivos.append("Combinação de chave Pix com contato ou pedido de urgência")

    score = min(score, 100)
    nivel = "CRITICO" if score >= 80 else "ALTO" if score >= 50 else "MEDIO" if score >= 25 else "BAIXO"

    return {
        "texto_extraido": texto_limpo.strip(),
        "chaves_pix": chaves_pix,
        "telefones": telefones,
        "cnpjs": cnpjs,
        "urls": urls,
        "score": score,
        "nivel_risco": nivel,
        "indicadores": motivos,
    }


def _dados_ocr_para_persistencia(dados: Dict) -> Dict:
    """Keep only low-risk aggregates in SQLite; detailed OCR remains transient."""
    contagens = {
        "chaves_pix": len(dados.get("chaves_pix") or []),
        "telefones": len(dados.get("telefones") or []),
        "cnpjs": len(dados.get("cnpjs") or []),
        "urls": len(dados.get("urls") or []),
    }
    resumo = (
        "OCR agregado; conteúdo e identificadores omitidos. "
        + "; ".join(f"{nome}={quantidade}" for nome, quantidade in contagens.items())
    )
    return {
        # Avoid retaining the uploaded filename, image fingerprint, raw text, or IOCs.
        "arquivo": "print",
        "hash_sha256": "",
        "texto_extraido": resumo,
        "chaves_pix": "[]",
        "telefones": "[]",
        "cnpjs": "[]",
        "urls": "[]",
    }


def processar_print(caminho: str, salvar_db: bool = True) -> Dict:
    path = Path(caminho)
    if not path.is_file():
        raise FileNotFoundError(f"Arquivo não encontrado: {caminho}")

    hash_sha256 = calcular_sha256(path)
    texto = extrair_texto_imagem(path)
    dados = extrair_indicadores_texto(texto)
    dados["arquivo"] = path.name
    dados["hash_sha256"] = hash_sha256

    if salvar_db:
        init_db()
        conn = get_connection()
        cur = conn.cursor()
        persistidos = _dados_ocr_para_persistencia(dados)
        cur.execute(
            """
            INSERT INTO analises_ocr (
                arquivo, hash_sha256, texto_extraido, chaves_pix, telefones, cnpjs, urls, score
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                persistidos["arquivo"],
                persistidos["hash_sha256"],
                persistidos["texto_extraido"],
                persistidos["chaves_pix"],
                persistidos["telefones"],
                persistidos["cnpjs"],
                persistidos["urls"],
                dados["score"],
            ),
        )
        dados["ocr_id"] = cur.lastrowid

        # Envia casos críticos (score >= 80) para tabela analises para acionar agente_alertas.py
        if dados["score"] >= 80:
            # Ranking/alert records must not become a second store for extracted IOCs.
            alvo = "print:ocr"
            resumo = (
                f"OCR crítico ({dados['score']}/100); conteúdo e identificadores omitidos. "
                f"{len(dados['indicadores'])} sinais agregados."
            )
            cur.execute(
                """
                INSERT INTO analises (origem, alvo, score, nivel_risco, indicadores, resumo)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    "ocr",
                    alvo,
                    dados["score"],
                    dados["nivel_risco"],
                    json.dumps([f"{len(dados['indicadores'])} sinais OCR agregados"], ensure_ascii=False),
                    resumo,
                ),
            )
            dados["analise_id"] = cur.lastrowid

        conn.commit()
        conn.close()

    return dados


def main():
    parser = argparse.ArgumentParser(description="Pega Raul — Módulo OCR de Prints de Golpes")
    parser.add_argument("arquivo", nargs="?", help="Caminho para uma imagem de print")
    parser.add_argument("--pasta", help="Processar todas as imagens de uma pasta")
    parser.add_argument("--json", action="store_true", help="Saída em formato JSON")
    parser.add_argument("--salvar-db", action="store_true", help="Persistir resultados no SQLite")
    args = parser.parse_args()

    resultados = []
    if args.pasta:
        exts = {".png", ".jpg", ".jpeg", ".webp", ".bmp"}
        for item in sorted(Path(args.pasta).iterdir()):
            if item.suffix.lower() in exts:
                resultados.append(processar_print(str(item), salvar_db=args.salvar_db))
    elif args.arquivo:
        resultados.append(processar_print(args.arquivo, salvar_db=args.salvar_db))
    else:
        parser.print_help()
        return

    if args.json:
        print(json.dumps(resultados if len(resultados) > 1 else resultados[0], indent=2, ensure_ascii=False))
    else:
        for r in resultados:
            print(f"=== {r['arquivo']} | Score: {r['score']}/100 ({r['nivel_risco']}) ===")
            print(f"SHA-256: {r['hash_sha256']}")
            print(f"Chaves Pix: {r['chaves_pix']}")
            print(f"Telefones : {r['telefones']}")
            print(f"CNPJs     : {r['cnpjs']}")
            print(f"URLs      : {r['urls']}")
            print(f"Motivos   : {r['indicadores']}\n")


if __name__ == "__main__":
    main()
