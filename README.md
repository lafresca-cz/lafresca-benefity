# La Fresca – žádost o zaměstnanecké benefity

Veřejný dotazník pro zaměstnance a administrace žádostí s přihlášením heslem. Web běží na Netlify, žádosti a přílohy se ukládají do Netlify Blobs.

- **Dotazník:** `https://<adresa-webu>/`
- **Administrace:** `https://<adresa-webu>/admin/` (přihlášení heslem, GitHub ani účet na Netlify nepotřebuješ)

## Jak to funguje

| Část | Soubor |
| --- | --- |
| Dotazník | `public/index.html` |
| Administrace (přihlášení, souhrny, tabulka, CSV) | `public/admin/index.html` |
| Serverová část (ukládání, přihlášení, přílohy) | `netlify/functions/api.mjs` |
| Nastavení Netlify | `netlify.toml` |

- Každá žádost se uloží jako samostatný záznam s unikátním klíčem. Nic se nepřepisuje a nikdy nic nemaže, ani administrace žádosti mazat neumí.
- Po uložení server žádost hned zpětně načte. Zaměstnanec uvidí „odesláno“ teprve tehdy, když je opravdu uložená.
- V administraci jde žádost **upravit** a přidat k ní soubory (PDF, fotky, Word, Excel, max. 4 MB na soubor). Původní hodnoty zůstávají v historii úprav.
- Přílohy (PDF a fotky, dohromady max. 4 MB) jsou dostupné jen po přihlášení do administrace.
- Přihlášení platí 12 hodin. Po 8 špatných pokusech se přihlašování na 15 minut zablokuje.
- Stránky mají `noindex`, vyhledávače je nebudou zobrazovat.

## Nasazení (jednorázově)

1. Na [app.netlify.com](https://app.netlify.com) zvol **Add new site → Import an existing project → GitHub** a vyber tenhle repozitář. Nastavení buildu se načte samo z `netlify.toml`.
2. V **Site configuration → Environment variables** přidej:
   - `ADMIN_PASSWORD`: heslo do administrace (aspoň 12 znaků).
   - `SESSION_SECRET` (nepovinné): dlouhý náhodný řetězec. Když ho nevyplníš, odvodí se z hesla.
3. Spusť **Deploy**. Při každé změně kódu na GitHubu se web nasadí znovu sám.

Heslo změníš v proměnné `ADMIN_PASSWORD` a novým nasazením (**Deploys → Trigger deploy**). Všichni přihlášení se tím odhlásí.

## Limity

- Netlify přijme v jednom požadavku asi 6 MB, proto mají přílohy limit 4 MB dohromady.
- Údaje (čísla účtů, data narození) jsou uložené u Netlify. Přístup k webu na Netlify proto dej jen lidem, kteří k nim smějí.
