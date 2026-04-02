# Pipeline Investigativo Forense para Análise de Fraudes Digitais

Projeto de **Trabalho de Conclusão de Curso (TCC II)** em **Ciência da Computação — PUC Minas**, com foco em **Computação Forense e Perícia Computacional**, voltado à **triagem, correlação e análise automatizada de artefatos de fraudes digitais**.

O sistema implementa um **pipeline modular investigativo**, capaz de realizar a extração, enriquecimento OSINT, correlação de evidências e geração de laudos periciais preliminares com apoio de técnicas de **Inteligência Artificial e Machine Learning**.

---

## Objetivo

O objetivo deste projeto é desenvolver um pipeline automatizado para apoiar a investigação de fraudes digitais, incluindo cenários como:

* **phishing por e-mail**
* **fraudes com boletos falsos**
* **fraudes via PIX**
* **links maliciosos**
* **análise de números telefônicos**
* **enriquecimento por fontes OSINT**
* **correlação entre múltiplos artefatos**

Além disso, o projeto integra técnicas de IA para **triagem inteligente e geração de parecer preliminar pericial**.

---

## Estrutura do Projeto

```text
TCC_2/
│
├── config/         # Configurações globais e variáveis do projeto
├── core/           # Núcleo do pipeline (custódia, anonimização, cache, LLM)
├── modules/        # Etapas investigativas
├── parsers/        # Parsers para diferentes tipos de artefato
├── prompts/        # Prompts utilizados pela IA
│
├── pipeline.py     # Orquestrador principal
├── requirements.txt
└── .gitignore
```

---

## Fluxo do Pipeline

O pipeline é dividido em etapas:

### 1. Pré-processamento e Extração

Responsável por identificar e extrair indicadores relevantes dos artefatos.

Exemplos:

* e-mails (`.eml`)
* PDFs
* HTML
* imagens
* exportações de WhatsApp
* arquivos texto

Indicadores extraídos:

* e-mails
* URLs
* domínios
* IPv4 / IPv6
* telefones
* CPFs / CNPJs
* hashes
* chaves PIX
* entidades nomeadas

---

### 2. Enriquecimento OSINT

Realiza consultas em fontes abertas para enriquecimento dos dados extraídos.

Exemplos de integrações:

* VirusTotal
* AbuseIPDB
* IPInfo
* URLScan
* WHOIS
* NumVerify

---

### 3. Correlação Forense

Correlaciona artefatos e indicadores para identificação de padrões suspeitos.

Exemplos:

* reutilização de domínio
* IP recorrente
* número associado a múltiplos incidentes
* links encurtados e redirecionamentos
* relação entre remetente e domínio

---

### 4. IA Forense

Utiliza modelos de IA para:

* triagem inicial
* classificação de phishing
* explicabilidade
* heurísticas investigativas
* parecer preliminar

---

### 5. Geração de Relatório

Gera relatório técnico com:

* resumo executivo
* evidências encontradas
* indicadores suspeitos
* correlação entre artefatos
* parecer automatizado
* cadeia de custódia

---

## Tecnologias Utilizadas

### Linguagem

* Python 3.12+

### Bibliotecas

* `pandas`
* `spacy`
* `presidio`
* `requests`
* `scikit-learn`
* `transformers`
* `lime`
* `reportlab`

### IA / ML

* BERT / Transformers
* LLM para análise pericial
* heurísticas baseadas em regras
* explicabilidade com LIME

---

## Instalação

Clone o projeto:

```bash
git clone <url-do-repositorio>
cd TCC_2
```

Crie o ambiente virtual:

```bash
python -m venv venv
```

Ative:

### Windows

```bash
venv\Scripts\activate
```

### Linux / macOS

```bash
source venv/bin/activate
```

Instale as dependências:

```bash
pip install -r requirements.txt
```

---

## Configuração

Crie um arquivo `.env` na raiz do projeto:

```env
VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=
URLSCAN_API_KEY=
WHOISXML_API_KEY=
NUMVERIFY_API_KEY=
ANTHROPIC_API_KEY=
```

> O arquivo `.env` **não deve ser versionado**.

---

## Execução

Rodar pipeline completo:

```bash
python pipeline.py
```

Executar etapa específica:

```bash
python pipeline.py --etapa 2
```

Executar caso específico:

```bash
python pipeline.py --raiz casos/caso_teste
```

---

## Aplicação Acadêmica

Este projeto foi desenvolvido como parte do TCC em **Computação Forense**, com foco em:

* automação investigativa
* apoio à perícia digital
* triagem inteligente
* resposta a incidentes
* fraudes digitais

---

## Autor

**Wallace Freitas Oliveira**
Ciência da Computação — 8º período
PUC Minas

---

## Licença

Uso acadêmico e educacional.
