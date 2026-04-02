"""
core/llm_client.py — Camada genérica de requisição LLM
Pipeline Investigativo Forense v3.0

Suporta: Gemini · OpenAI · Claude (Anthropic) · OpenRouter
Configuração via .env — zero alteração de código para trocar o provider.

Responsabilidades desta camada:
  - Receber prompt montado externamente
  - Enviar para o provider configurado
  - Retornar resposta bruta (str)
  - Registrar hash do prompt para auditabilidade (cadeia de custódia)
  - Tratar erros com fallback gracioso

O que esta camada NÃO faz:
  - Não monta prompts (responsabilidade do correlacao_llm.py)
  - Não parseia JSON da resposta (responsabilidade do chamador)
  - Não decide qual prompt usar (responsabilidade do PromptManager)
"""

import hashlib
import json
import re
import requests

from config.settings import (
    LLM_PROVIDER,
    LLM_API_KEY,
    LLM_MODEL,
    LLM_BASE_URL,
    LLM_TEMPERATURE,
    LLM_MAX_TOKENS,
)


# ══════════════════════════════════════════════════════════════════════════════
# Resultado padronizado de uma chamada LLM
# ══════════════════════════════════════════════════════════════════════════════

class ResultadoLLM:
    """
    Encapsula a resposta de qualquer provider de forma uniforme.
    Permite que o chamador não precise saber qual provider foi usado.
    """

    def __init__(
        self,
        texto_bruto: str,
        prompt_hash: str,
        provider: str,
        modelo: str,
        sucesso: bool,
        erro: str = "",
    ):
        self.texto_bruto  = texto_bruto
        self.prompt_hash  = prompt_hash
        self.provider     = provider
        self.modelo       = modelo
        self.sucesso      = sucesso
        self.erro         = erro

    def extrair_json(self) -> dict:
        """
        Extrai o primeiro objeto JSON encontrado na resposta.
        Robusto a respostas com texto antes/depois do JSON.
        """
        if not self.sucesso:
            return {"status": "erro_llm", "detalhe": self.erro}

        match = re.search(r"\{.*\}", self.texto_bruto, re.DOTALL)
        if not match:
            return {"status": "json_nao_encontrado", "resposta_bruta": self.texto_bruto[:500]}

        try:
            return json.loads(match.group())
        except json.JSONDecodeError as e:
            return {"status": "json_invalido", "erro": str(e), "trecho": match.group()[:300]}

    def para_registro_custodia(self) -> dict:
        """
        Retorna dicionário para registro na cadeia de custódia.
        Garante que o prompt e a resposta são rastreáveis via hash.
        """
        return {
            "provider"   : self.provider,
            "modelo"     : self.modelo,
            "prompt_hash": self.prompt_hash,
            "sucesso"    : self.sucesso,
            "erro"       : self.erro,
            "chars_resposta": len(self.texto_bruto),
        }


# ══════════════════════════════════════════════════════════════════════════════
# Gerenciador de prompts (lê e renderiza prompts.json)
# ══════════════════════════════════════════════════════════════════════════════

class PromptManager:
    """
    Carrega prompts do arquivo JSON editável.
    Permite editar os templates sem alterar código.
    Registra o hash do arquivo de prompts na custódia para auditabilidade.
    """

    ARQUIVO_PROMPTS = "prompts/prompts.json"

    def __init__(self):
        self._prompts: dict = {}
        self._arquivo_hash: str = ""
        self._carregar()

    def _carregar(self):
        import os
        caminho = self.ARQUIVO_PROMPTS
        if not os.path.isfile(caminho):
            print(f"  [AVISO] {caminho} não encontrado. Usando prompts embutidos.")
            self._prompts = {}
            return

        with open(caminho, "r", encoding="utf-8") as f:
            conteudo = f.read()

        self._arquivo_hash = hashlib.sha256(conteudo.encode()).hexdigest()
        self._prompts = json.loads(conteudo)

    def hash_arquivo(self) -> str:
        """Hash SHA-256 do arquivo de prompts — para registro na custódia."""
        return self._arquivo_hash

    def obter_template(self, nome: str) -> tuple[str, str]:
        """
        Retorna (template, versao) do prompt pelo nome.
        Lança KeyError se o nome não existir.
        """
        if nome not in self._prompts:
            raise KeyError(f"Prompt '{nome}' não encontrado em {self.ARQUIVO_PROMPTS}")
        entrada = self._prompts[nome]
        return entrada["template"], entrada.get("versao", "?")

    def renderizar(self, nome: str, variaveis: dict) -> tuple[str, str, str]:
        """
        Substitui variáveis no template e retorna:
          (prompt_renderizado, versao_prompt, hash_prompt)

        O hash do prompt renderizado é calculado APÓS a substituição,
        garantindo que qualquer mudança nas variáveis ou no template
        seja detectável na cadeia de custódia.
        """
        template, versao = self.obter_template(nome)

        prompt = template
        for chave, valor in variaveis.items():
            placeholder = "{" + chave + "}"
            prompt = prompt.replace(placeholder, str(valor) if valor is not None else "N/A")

        prompt_hash = hashlib.sha256(prompt.encode()).hexdigest()
        return prompt, versao, prompt_hash

    def listar_prompts(self) -> list[str]:
        return [k for k in self._prompts if not k.startswith("_")]


# ══════════════════════════════════════════════════════════════════════════════
# Cliente LLM genérico
# ══════════════════════════════════════════════════════════════════════════════

class LLMClient:
    """
    Camada de requisição genérica para múltiplos providers.
    Configurado via settings.py / .env — zero alteração de código
    para trocar entre Gemini, OpenAI, Claude ou OpenRouter.
    """

    def __init__(self):
        self.provider    = LLM_PROVIDER
        self.api_key     = LLM_API_KEY
        self.model       = LLM_MODEL
        self.base_url    = LLM_BASE_URL
        self.temperature = LLM_TEMPERATURE
        self.max_tokens  = LLM_MAX_TOKENS

    def gerar(self, prompt: str) -> ResultadoLLM:
        """
        Ponto de entrada único para qualquer provider.
        Retorna ResultadoLLM independentemente do provider usado.
        """
        prompt_hash = hashlib.sha256(prompt.encode()).hexdigest()

        if not self.api_key:
            return ResultadoLLM(
                texto_bruto="", prompt_hash=prompt_hash,
                provider=self.provider, modelo=self.model,
                sucesso=False,
                erro=f"LLM_API_KEY não configurada para provider '{self.provider}'",
            )

        try:
            if self.provider == "gemini":
                texto = self._gemini(prompt)
            elif self.provider in ("openai", "openrouter"):
                texto = self._chat_completion(prompt)
            elif self.provider == "anthropic":
                texto = self._anthropic(prompt)
            else:
                return ResultadoLLM(
                    texto_bruto="", prompt_hash=prompt_hash,
                    provider=self.provider, modelo=self.model,
                    sucesso=False, erro=f"Provider não suportado: {self.provider}",
                )

            return ResultadoLLM(
                texto_bruto=texto, prompt_hash=prompt_hash,
                provider=self.provider, modelo=self.model,
                sucesso=True,
            )

        except Exception as e:
            return ResultadoLLM(
                texto_bruto="", prompt_hash=prompt_hash,
                provider=self.provider, modelo=self.model,
                sucesso=False, erro=str(e),
            )

    # ── Implementações por provider ───────────────────────────────────────────

    def _gemini(self, prompt: str) -> str:
        import google.generativeai as genai
        genai.configure(api_key=self.api_key)
        model = genai.GenerativeModel(self.model)
        resp  = model.generate_content(prompt)
        return resp.text

    def _chat_completion(self, prompt: str) -> str:
        """OpenAI e OpenRouter compartilham o mesmo formato de API."""
        url = f"{self.base_url}/chat/completions"
        resp = requests.post(
            url,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type" : "application/json",
            },
            json={
                "model"      : self.model,
                "temperature": self.temperature,
                "max_tokens" : self.max_tokens,
                "messages"   : [
                    {
                        "role"   : "system",
                        "content": "Você é um perito forense computacional especializado em fraudes digitais no Brasil.",
                    },
                    {"role": "user", "content": prompt},
                ],
            },
            timeout=60,
        )
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"]

    def _anthropic(self, prompt: str) -> str:
        """Claude (Anthropic) via SDK oficial."""
        import anthropic
        client = anthropic.Anthropic(api_key=self.api_key)
        msg    = client.messages.create(
            model      = self.model,
            max_tokens = self.max_tokens,
            messages   = [{"role": "user", "content": prompt}],
        )
        return msg.content[0].text


# ── Singleton para reutilização entre chamadas ────────────────────────────────
_cliente_llm: LLMClient | None = None
_prompt_mgr : PromptManager | None = None

def get_llm_client() -> LLMClient:
    global _cliente_llm
    if _cliente_llm is None:
        _cliente_llm = LLMClient()
    return _cliente_llm

def get_prompt_manager() -> PromptManager:
    global _prompt_mgr
    if _prompt_mgr is None:
        _prompt_mgr = PromptManager()
    return _prompt_mgr
