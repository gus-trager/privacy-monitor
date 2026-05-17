# Extensão de Privacidade - Roteiro 4

## 1. Objetivo

Esta extensão Firefox/WebExtension foi criada para detectar e apresentar ao usuário vetores comuns de rastreamento e ameaças a privacidade durante a navegação web. A análise é local e heurística.

A extensão não bloqueia requisições, não altera o funcionamento normal das páginas e não envia dados para servidores externos. O objetivo é observar sinais técnicos e apresentar um resumo compreensível no popup.

## 2. Funcionalidades

- Detecção de domínios de terceira parte usando a API `webRequest`.
- Registro dos tipos de recursos carregados: scripts, imagens, folhas de estilo, XHR/fetch, subframes, mídia, fontes e outros.
- Coleta e classificação de cookies de primeira parte, terceira parte, sessão e persistentes.
- Coleta de uso da Web Storage API: `localStorage` e `sessionStorage`.
- Detecção de bancos IndexedDB via `indexedDB.databases()`, quando suportado.
- Monitoramento de APIs associadas a browser fingerprinting: Canvas, WebGL e AudioContext.
- Identificação heurística de possível cookie syncing.
- Identificação heurística de possível browser hijacking/hooking.
- Cálculo de um Privacy Score de 0 a 100 com motivos de perda de pontos.

## 3. Estrutura do projeto

- `manifest.json`: configura a extensão Firefox/WebExtension em Manifest V2, permissões, background script, content script e popup.
- `background_analysis.js`: background script principal. Monitora requisições, headers, cookies, eventos recebidos dos scripts e calcula o Privacy Score.
- `content_script.js`: roda nas páginas, coleta Web Storage e IndexedDB, injeta `page_fingerprinting.js` e repassa eventos ao background.
- `page_fingerprinting.js`: roda no contexto real da página e intercepta chamadas a APIs sensíveis de fingerprinting e navegação.
- `popup.html`: estrutura da interface da extensao.
- `popup.js`: busca os dados da aba ativa e renderiza métricas, listas e alertas.
- `popup.css`: estilos do popup e indicadores visuais do Privacy Score.

## 4. Instalação temporária no Firefox

1. Abra o Firefox.
2. Acesse `about:debugging`.
3. Clique em "Este Firefox".
4. Clique em "Carregar extensão temporária".
5. Selecione o arquivo `manifest.json` deste diretório.
6. Abra uma página comum e clique no ícone da extensão para visualizar a análise.

## 5. Como testar com web-ext

Caso o `web-ext` esteja instalado ou possa ser instalado no ambiente:

```bash
npm install --global web-ext
web-ext run
```

O comando inicia o Firefox com a extensão carregada temporariamente.

## 6. Como usar

1. Abra uma página web no Firefox.
2. Aguarde o carregamento da página.
3. Clique no ícone da extensão.
4. Analise as seções do painel: Resumo, Privacy Score, Terceiros, Cookies, Storage, Fingerprinting, Cookie Syncing, Hijacking/Hooking e Detalhes técnicos.
5. Clique em "Atualizar análise" para solicitar nova coleta de storage e atualizar os dados exibidos.

## 7. Metodologia do Privacy Score

O score começa em 100 pontos. Quanto maior o score, melhor a privacidade observada. O valor final é limitado ao intervalo de 0 a 100.

Perdas aplicadas:

- 1 ponto por domínio de terceira parte, até o limite de 12 pontos.
- 1 ponto a cada 2 scripts de terceira parte, arredondando para cima, até o limite de 8 pontos.
- 1 ponto por cookie de terceira parte, até o limite de 8 pontos.
- 1 ponto a cada 2 cookies persistentes, arredondando para cima, até o limite de 6 pontos.
- Até 9 pontos por armazenamento local: 3 pontos para `localStorage`, 2 pontos para `sessionStorage` e 4 pontos para IndexedDB.
- 10 pontos se houver eventos de Canvas fingerprinting.
- 10 pontos se houver eventos de WebGL fingerprinting.
- 10 pontos se houver eventos de AudioContext fingerprinting.
- 6 pontos se houver possível cookie syncing.
- 10 pontos se houver possível hijacking/hooking.
- 3 pontos se houver possível supercookie via ETag ou HSTS.

Classificação:

- 80 a 100: Boa privacidade.
- 60 a 79: Privacidade moderada.
- 40 a 59: Atenção.
- 0 a 39: Alto risco de rastreamento.

Os itens reduzem a pontuação porque representam superfícies conhecidas de rastreamento: comunicação com terceiros, armazenamento persistente, identificadores em cookies, técnicas de fingerprinting e sinais de redirecionamento ou hooking.

A metodologia usa pesos por família de risco. Sinais fortes e mais invasivos, como fingerprinting e hijacking/hooking, recebem penalidade alta. Sinais volumétricos, como muitos domínios ou scripts de terceira parte, recebem teto menor para evitar que sites grandes sejam classificados como alto risco apenas por terem muitos recursos externos. Cookie syncing e supercookies são tratados como heurísticas relevantes, mas com peso menor que fingerprinting porque podem gerar falsos positivos dependendo da URL e dos headers.

## 8. Heurísticas usadas

- Terceiros: uma requisição é classificada como terceira parte quando o domínio registrável do recurso é diferente do domínio registrável da página principal. A implementação usa uma heurística simples para domínios como `.com.br` e `.co.uk`, sem uma lista pública completa de sufixos.
- Scripts suspeitos: scripts de terceira parte são marcados quando possuem URL longa, muitos parâmetros ou termos como `hook`, `beef`, `redirect`, `tracker`, `analytics`, `pixel`, `collect`, `ads`, `adservice`, `doubleclick`, `fingerprint` ou `sync`. Eles são exibidos na seção Terceiros como scripts externos suspeitos, pois indicam risco de rastreamento ou sincronização, mas não são classificados automaticamente como hijacking.
- Cookies: cookies são classificados como persistentes quando possuem `expirationDate` e como cookies de sessão quando não possuem. A classificação primeira parte/terceira parte compara o domínio do cookie com o domínio da página.
- Supercookies: headers `ETag` e `Strict-Transport-Security` são tratados apenas como possíveis indícios relacionados a persistência. A extensão não afirma que há supercookie com certeza.
- Fingerprinting: chamadas a `HTMLCanvasElement.toDataURL`, `CanvasRenderingContext2D.getImageData`, `WebGLRenderingContext.getParameter`, `WebGL2RenderingContext.getParameter`, `getExtension("WEBGL_debug_renderer_info")`, `AudioContext.createOscillator`, `AudioContext.createDynamicsCompressor` e APIs equivalentes de `OfflineAudioContext` são registradas como eventos sensíveis.
- Cookie syncing: URLs de terceiros com parâmetros como `uid`, `user_id`, `userid`, `id`, `cid`, `sync`, `partner`, `match`, `redirect`, `gdpr` ou `consent` são registradas como possíveis eventos de sincronização de identificadores. Para reduzir falsos positivos, parâmetros curtos como `id` e `cid` precisam aparecer como nome exato de parâmetro, e termos de caminho como `sync`, `match` e `partner` são avaliados por tokens. Eventos repetidos do mesmo domínio, tipo de recurso, caminho e conjunto de termos são deduplicados.
- Hijacking/hooking: chamadas a `window.location.assign`, `window.location.replace`, alterações observadas em `window.location.href`, `history.pushState` e `history.replaceState` são monitoradas. Navegações internas no mesmo domínio, comuns em sites SPA, são exibidas apenas como navegações programáticas observadas. O alerta de possível hijacking/hooking é reservado para troca de domínio, termo suspeito na URL ou redirecionamento programático sensível. Scripts suspeitos aparecem separadamente em Terceiros. Essa detecção é heurística e não prova ataque.

## 9. Limitações conhecidas

- Algumas APIs podem ser bloqueadas por permissões do navegador, CSP da página ou páginas internas do Firefox.
- Cookie syncing é inferido por heurística e pode gerar falsos positivos.
- Fingerprinting pode ocorrer por técnicas não monitoradas pela extensão.
- Detecção de hijacking/hooking não é prova definitiva de ataque, e navegações internas normais podem aparecer apenas como eventos observados.
- IndexedDB depende do suporte a `indexedDB.databases()`.
- A classificação de domínio registrável não usa a Public Suffix List completa.
- A coleta de cookies depende do que a API `cookies` permite consultar no contexto da extensão.

## 10. Testes manuais sugeridos

- Sites simples ou locais, para observar se páginas sem terceiros geram baixo volume de alertas.
- Portais com muitos terceiros, para observar domínios externos, scripts, cookies e possíveis sincronizações.
- `https://fingerprintable.org/`
- `https://amiunique.org/`
- `https://coveryourtracks.eff.org/`

## 11. Referências

- MDN WebExtensions - Sua primeira extensão: https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/Your_first_WebExtension
- MDN WebExtensions API Reference: https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API
- MDN privacy.websites API: https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/privacy/websites
- MDN webRequest API: https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/webRequest
- Mozilla Add-ons Blog sobre data collection consent: https://blog.mozilla.org/addons/
- StoragErazor / nicedoc.io: https://nicedoc.io/kkapsner/StoragErazor
- fingerprintable.org: https://fingerprintable.org/
- amiunique.org: https://amiunique.org/
- Cover Your Tracks / EFF: https://coveryourtracks.eff.org/
- Firefox Multi-Account Containers: https://addons.mozilla.org/firefox/addon/multi-account-containers/
