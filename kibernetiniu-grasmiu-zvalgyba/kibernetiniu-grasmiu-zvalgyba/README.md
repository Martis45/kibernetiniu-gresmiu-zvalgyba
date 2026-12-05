# Kibernetinių grėsmių žvalgybos prototipas (kursinis projektas)

Prototipas analizuoja URL, el. laiško tekstą (ir pasirinktinai skriptą), įvertina riziką hibridiniu būdu
(deterministiniai požymiai + VirusTotal reputacija + LLM paaiškinimas) ir pateikia rizikos lygį
(`maža` / `vidutinė` / `aukšta` / `neaišku`) su paaiškinimu lietuvių kalba.

> Dirbtinis intelektas gali klysti. Rezultatas yra patarimas, o ne galutinis sprendimas.

## Struktūra

```
app/          prototipas (FastAPI sąsaja, požymiai, reputacija, LLM, taisyklės, ataskaita)
experiment/   konfigūracijų A/B/C palyginimas, rinkinio įkėlimas, anonimizavimo patikra
tests/        pytest testai, pavadinti pagal reikalavimų R-kodus
docs/rules.md galutinio rizikos lygio taisyklės
```

## Paleidimas

```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 1. VirusTotal raktas (nemokamas)
Užsiregistruokite virustotal.com, profilyje raskite API key ir nustatykite:
```bash
export VT_API_KEY=...        # Windows PowerShell: $env:VT_API_KEY="..."
```
Viešo API limitai: 4 užklausos per minutę, 500 per parą, tik nekomerciniam naudojimui. Programa
laikosi šių limitų ir talpina rezultatus (talpykloje saugoma tik URL išmaiša).

### 2. LLM (pasirinkite vieną)
**Lokalus modelis (nemokamas):** įdiekite Ollama (ollama.com), tada
```bash
ollama pull llama3.2:3b
export LLM_PROVIDER=ollama
```
**Debesų modelis (reikia API rakto):**
```bash
export LLM_PROVIDER=anthropic
export ANTHROPIC_API_KEY=...
export ANTHROPIC_MODEL=claude-haiku-5-5     # pasirinktinai
```
**Be LLM:** `export LLM_PROVIDER=none` (veiks tik konfigūracija B).

### 3. Web sąsaja
```bash
uvicorn app.main:app --reload
```
Atidarykite http://127.0.0.1:8000. API: `POST /api/analyze` (JSON) ir `POST /api/report` (HTML ataskaita);
laukai: `type` (`url` | `email` | `script`), `content`, `mode` (`hybrid` pagal nutylėjimą).

## Testai

```bash
python -m pytest -v
```
Testai naudoja imitacijas (be tinklo ir be raktų). `tests/test_api_optional.py` praleidžiamas, jei neįdiegti
`fastapi` ir `httpx`.

## Eksperimentas (A / B / C palyginimas)

1. Sudarykite savo rinkinį CSV formatu (pavyzdys: `experiment/dataset_example.csv`; kursiniame darbe naudotas `experiment/dataset_synthetic_lt.csv` – 80 įrašų, 60 sintetinių ir 20 realių teisėtų URL):
   `id,type,language,origin,label,content`; `type`: url/email/script; `language`: lt/en;
   `origin`: real/synthetic; `label`: phishing/legit.
2. Anonimizuokite realius laiškus ir patikrinkite: `python -m experiment.check_pii mano_rinkinys.csv`
   (automatiškai randa el. paštus ir telefonus; vardus ir pavardes patikrinkite rankiniu būdu).
3. Paleiskite: `python -m experiment.run_eval --dataset mano_rinkinys.csv --provider ollama --repeats 3 --out rezultatai.json`
   Skaičiuojami accuracy, precision, recall, F1, FPR ir „neaišku“ dalis (kiekvienai konfigūracijai, pagal kalbą ir kilmę),
   LLM bandymai kartojami `--repeats` kartų ir pateikiamas išsibarstymas (std).
   VirusTotal limitas reiškia ~4 URL per minutę, todėl URL dalį rinkinyje apribokite (~200 URL užtrunka ~50 min.).
4. Tik kodo patikrai be tinklo: `python -m experiment.run_eval --dataset experiment/dataset_example.csv --offline`
   (naudoja imitaciją, **ne tikri rezultatai**).

## Žinomi ribotumai
- Domeno registracijos amžius nenustatomas (nėra WHOIS/RDAP šaltinio); sistema tai nurodo kaip „neprieinama“.
- Reputacijai naudojamas tik pirmas laiško URL; VirusTotal nežinomi URL (404) nesiunčiami skenuoti.
- Skriptai analizuojami tik statiškai pagal šablonus ir niekada nevykdomi.
- Lietuvių kalbos kokybė LLM atžvilgiu nepatikrinta; ji matuojama eksperimentu.
