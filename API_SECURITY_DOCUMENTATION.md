# Documentacao da API Securityy e Revisao de Seguranca

## 1. Resumo Executivo

A Securityy e uma API em Laravel 13 focada em autenticacao, autorizacao e acesso a dados com consciencia de tenant. A aplicacao expoe uma superficie pequena, mas altamente sensivel do ponto de vista de seguranca.

As areas principais da API sao:

- registo de conta
- login com MFA opcional
- dashboard seguro para utilizador autenticado
- dashboard administrativo protegido por role e ability
- refresh de sessao com access token e refresh token
- verificacao de email
- reset de password
- acesso ao perfil autenticado
- leitura de utilizadores com escopo por tenant
- leitura de audit logs administrativos com escopo por tenant

O projeto usa Laravel Sanctum para access tokens, um modelo customizado para refresh tokens, desafios MFA persistidos, policies para autorizacao por recurso, abilities ao nivel do token e rate limiting configurado por named rate limiters.

Este documento organiza o sistema em quatro perguntas centrais:

- o que esta API e
- como ela funciona
- como ela protege o acesso
- que problemas foram encontrados e corrigidos

## 2. Perfil da API

### 2.1 O que esta aplicacao e na pratica

Este projeto e um backend Laravel orientado a API.

Embora o repositorio ainda tenha a estrutura padrao do framework para web, views e session, o centro funcional do sistema esta nas rotas definidas em [routes/api.php](routes/api.php), nos controllers de autenticacao e nas camadas de seguranca que protegem esse trafego.

Na pratica, o sistema foi desenhado para ser consumido por clientes desacoplados, como:

- frontend SPA
- aplicacao mobile
- painel administrativo separado
- outro servico interno

### 2.2 Estilo arquitetural

O estilo da API e uma combinacao de REST pragmatica com endpoints orientados a fluxo de identidade.

Isto significa que a API mistura:

- rotas de recurso, como leitura de utilizadores e logs
- rotas de processo, como login, refresh, MFA, verificacao e reset de password

Exemplos de rotas de recurso:

- `GET /api/me`
- `GET /api/users/{user}`
- `GET /api/admin/users`
- `GET /api/admin/audit-logs`

Exemplos de rotas de processo:

- `POST /api/register`
- `POST /api/login`
- `POST /api/mfa/verify`
- `POST /api/refresh`
- `POST /api/logout`
- `POST /api/forgot-password`
- `POST /api/reset-password`

Portanto, esta nao e uma API CRUD generica. E uma API de identidade, seguranca e administracao.

### 2.3 Como a API comunica

O contrato externo e HTTP com JSON.

Na pratica:

- o cliente envia requests HTTP
- o corpo e normalmente JSON
- a resposta e JSON
- erros de validacao, autenticacao e autorizacao tambem sao devolvidos em JSON

O output e estruturado com resources e collections, incluindo:

- [app/Http/Resources/UserResource.php](app/Http/Resources/UserResource.php)
- [app/Http/Resources/AuthResponseResource.php](app/Http/Resources/AuthResponseResource.php)
- [app/Http/Resources/MessageResource.php](app/Http/Resources/MessageResource.php)
- [app/Http/Resources/AdminUserResource.php](app/Http/Resources/AdminUserResource.php)
- [app/Http/Resources/AdminUserCollection.php](app/Http/Resources/AdminUserCollection.php)
- [app/Http/Resources/AuthAuditLogResource.php](app/Http/Resources/AuthAuditLogResource.php)
- [app/Http/Resources/AdminAuthAuditLogResource.php](app/Http/Resources/AdminAuthAuditLogResource.php)
- [app/Http/Resources/AuthAuditLogCollection.php](app/Http/Resources/AuthAuditLogCollection.php)

### 2.4 Usa sessions ou tokens

A resposta correta e: o projeto tem suporte a session por heranca natural do Laravel, mas o desenho real desta API e centrado em tokens.

O framework continua com infraestrutura stateful, configuracoes como [config/session.php](config/session.php) e suporte do Sanctum a cenarios stateful em [config/sanctum.php](config/sanctum.php). Isso existe porque Laravel e Sanctum suportam mais de um modelo de autenticacao.

Mesmo assim, o fluxo operativo desta API e token-based:

- o login devolve `access_token`
- o login devolve `refresh_token`
- as rotas protegidas usam `auth:sanctum`
- o cliente envia `Authorization: Bearer ...`
- quando o access token expira, o cliente usa o refresh token para renovar a sessao

Logo, para o consumidor da API, o comportamento principal e stateless entre requests normais: cada request autenticada depende do bearer token enviado pelo cliente.

### 2.5 Como um cliente deve consumir a API

Fluxo esperado para um cliente frontend ou mobile:

1. Registar com `POST /api/register`
2. Confirmar email, se a politica exigir
3. Fazer login com `POST /api/login`
4. Se MFA estiver ativo, completar `POST /api/mfa/verify`
5. Guardar `access_token` e `refresh_token`
6. Enviar `Authorization: Bearer <access_token>` nas rotas protegidas
7. Quando o access token expira, chamar `POST /api/refresh`
8. No logout, chamar `POST /api/logout` e apagar os tokens locais

## 3. Superficie da API

As rotas publicas e protegidas estao definidas em [routes/api.php](routes/api.php).

### 3.1 Rotas publicas

- `POST /api/register`
- `POST /api/login`
- `POST /api/mfa/verify`
- `POST /api/refresh`
- `POST /api/forgot-password`
- `POST /api/reset-password`
- `POST /api/email/verification-notification`
- `GET /api/email/verify/{id}/{hash}`

### 3.2 Rotas autenticadas

- `POST /api/logout`
- `GET /api/me`
- `GET /api/dashboard`
- `GET /api/admin/dashboard`
- `POST /api/mfa/enable`
- `POST /api/mfa/disable`
- `GET /api/users/{user}`
- `GET /api/admin/users`
- `GET /api/admin/audit-logs`

### 3.3 Modelo de protecao das rotas

- os endpoints publicos usam throttles dedicados
- os endpoints protegidos exigem `auth:sanctum`
- alguns endpoints exigem tambem abilities do token
- `GET /api/users/{user}` exige verificacao adicional da `UserPolicy`
- `GET /api/admin/dashboard` exige em simultaneo autenticacao, ability e role administrativa

## 4. Organizacao Interna da Aplicacao

### 4.1 Routes

As rotas em [routes/api.php](routes/api.php) definem:

- que endpoint existe
- que controller o atende
- que middleware protege esse endpoint
- que throttle ou abilities sao exigidos

### 4.2 Controllers

#### [app/Http/Controllers/AuthController.php](app/Http/Controllers/AuthController.php)

Este e o controller central da autenticacao e da seguranca. Implementa:

- registo
- login
- verificacao MFA
- ativacao e desativacao de MFA
- refresh token
- verificacao de email
- reenvio de email de verificacao
- logout
- endpoint `me`

Responsabilidades internas relevantes:

- normalizar input antes da validacao
- emitir access tokens e refresh tokens
- persistir metadata dos refresh tokens
- criar desafios MFA e enviar codigos por email
- registar eventos sensiveis em audit log
- aplicar contadores anti-abuso com cache
- aplicar headers anti-cache em respostas sensiveis

#### [app/Http/Controllers/PasswordResetController.php](app/Http/Controllers/PasswordResetController.php)

Implementa:

- envio do link de reset de password
- atualizacao da password usando o broker
- invalidacao de sessoes e tokens apos reset bem sucedido
- invalidacao de desafios MFA pendentes apos reset bem sucedido

#### [app/Http/Controllers/UserController.php](app/Http/Controllers/UserController.php)

Implementa:

- listagem de utilizadores para admins com escopo por tenant
- detalhe de utilizador com autorizacao por policy

#### [app/Http/Controllers/DashboardController.php](app/Http/Controllers/DashboardController.php)

Implementa:

- dashboard seguro para utilizadores autenticados com a ability `dashboard:read`
- dashboard administrativo para utilizadores com role `admin` e ability `admin:dashboard:read`

O dashboard normal devolve um resumo controlado do estado do utilizador:

- identidade basica
- tenant atual
- estado de MFA
- estado de verificacao de email
- numero de access tokens ativos
- numero de refresh tokens ativos
- eventos recentes de autenticacao do proprio utilizador

O dashboard administrativo devolve um resumo agregado do tenant:

- tenant atual do admin
- numero de utilizadores do tenant
- numero de admins do tenant
- numero total de audit events do tenant
- eventos recentes de auditoria do tenant

#### [app/Http/Controllers/AuthAuditLogController.php](app/Http/Controllers/AuthAuditLogController.php)

Implementa:

- listagem de audit logs para admins com escopo por tenant

### 4.3 Middleware

#### [app/Http/Middleware/EnsureJsonPayloadWithinLimit.php](app/Http/Middleware/EnsureJsonPayloadWithinLimit.php)

Objetivos:

- rejeitar requests demasiado grandes
- rejeitar `Transfer-Encoding: chunked` quando essa opcao esta desativada
- medir o tamanho real do body alem do `Content-Length`

#### [app/Http/Middleware/EnsureUserRole.php](app/Http/Middleware/EnsureUserRole.php)

Objetivo:

- aplicar autorizacao baseada em role quando isso for exigido por middleware
- endurecer rotas administrativas que nao devem depender apenas das abilities do token

#### [app/Http/Middleware/AddApiSecurityHeaders.php](app/Http/Middleware/AddApiSecurityHeaders.php)

Objetivo:

- adicionar headers HTTP defensivos a todas as respostas da API

Headers relevantes:

- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()`

Esta middleware esta registada em [bootstrap/app.php](bootstrap/app.php) para as rotas da API.

### 4.4 Models

#### [app/Models/User.php](app/Models/User.php)

Comportamentos importantes:

- hash de password via cast
- relacao com tenant
- relacao com refresh tokens
- relacao com desafios MFA
- abilities default por token
- geracao de access tokens
- helpers de revogacao e pruning

#### [app/Models/RefreshToken.php](app/Models/RefreshToken.php)

Guarda:

- hash do token, nunca o plaintext
- endereco IP
- User-Agent
- expiracao
- estado de revogacao
- access token associado

#### [app/Models/MfaChallenge.php](app/Models/MfaChallenge.php)

Guarda:

- hash do challenge token
- hash do codigo MFA
- nome do dispositivo
- endereco IP
- User-Agent
- expiracao
- timestamps de verificacao e consumo

#### [app/Models/AuthAuditLog.php](app/Models/AuthAuditLog.php)

Guarda:

- eventos de autenticacao e seguranca
- metadata sanitizada do evento
- referencia ao tenant e ao utilizador

#### [app/Models/Tenant.php](app/Models/Tenant.php)

Representa:

- o limite organizacional usado para scoping de utilizadores e logs

### 4.5 Resources e Collections

Os resources transformam dados internos em JSON de saida estavel.

Isto melhora:

- consistencia do contrato
- ocultacao de detalhes internos
- evolucao segura da API
- paginacao estruturada

### 4.6 Configuracao

Boa parte do comportamento operacional esta em ficheiros de configuracao, sobretudo:

- [config/security.php](config/security.php)
- [config/sanctum.php](config/sanctum.php)
- [config/auth.php](config/auth.php)
- [config/cors.php](config/cors.php)
- [config/mail.php](config/mail.php)

## 5. Fluxos Principais da API

### 5.1 Registo

A logica de registo esta em [app/Http/Controllers/AuthController.php](app/Http/Controllers/AuthController.php).

Decisoes de desenho:

- o input e normalizado antes da validacao
- a password segue politica forte
- o email e convertido para minusculas antes da verificacao de unicidade
- contas existentes recebem resposta generica para reduzir enumeracao
- e criado automaticamente um tenant para o novo utilizador
- o cliente nao pode injetar livremente o role do utilizador
- se verificacao de email for obrigatoria, o registo nao emite tokens

Intencao de seguranca:

- reduzir enumeracao de contas
- impedir role injection
- impor passwords fortes
- criar a relacao de tenant logo no nascimento da conta

### 5.2 Login

O login tambem esta em [app/Http/Controllers/AuthController.php](app/Http/Controllers/AuthController.php).

Decisoes de desenho:

- o email e normalizado antes da pesquisa
- credenciais invalidas devolvem erro generico
- falhas repetidas sao contadas por email mais IP
- o modo blacklist pode bloquear temporariamente mesmo password correta apos o threshold
- contas nao verificadas nao recebem tokens quando essa politica esta ativa
- se MFA estiver ativo, o login devolve um desafio em vez de tokens
- se MFA nao estiver ativo, access token e refresh token sao emitidos em conjunto

Intencao de seguranca:

- limitar brute force
- reduzir fuga de existencia de contas
- exigir verificacao de email antes da sessao autenticada
- introduzir um segundo fator quando ativado

### 5.3 MFA

Criacao e verificacao do desafio MFA estao em [app/Http/Controllers/AuthController.php](app/Http/Controllers/AuthController.php).

Criacao do desafio:

- gera um challenge token aleatorio
- gera um codigo aleatorio de 6 digitos
- guarda apenas hashes
- envia o codigo por email via [app/Notifications/MfaCodeNotification.php](app/Notifications/MfaCodeNotification.php)
- guarda nome do dispositivo, IP e User-Agent
- define expiracao explicita

Verificacao do desafio:

- procura o desafio pelo hash do challenge
- rejeita registos expirados ou consumidos
- aplica validacao de contexto por IP e User-Agent conforme configuracao
- controla tentativas restantes em cache
- consome o desafio em sucesso
- consome o desafio em context mismatch
- consome e bloqueia o desafio quando as tentativas esgotam

Intencao de seguranca:

- impedir brute force do codigo MFA
- impedir replay a partir de outro contexto
- impedir reutilizacao do desafio

### 5.4 Access token e refresh token

O sistema usa um modelo hibrido:

- access token via Sanctum
- refresh token customizado em [app/Models/RefreshToken.php](app/Models/RefreshToken.php)

#### Access token

Caracteristicas:

- curta duracao
- abilities ou scopes
- autenticacao de requests protegidas
- revogavel no logout
- sujeito a limite de quantidade ativa

#### Refresh token

Caracteristicas:

- guardado por hash
- expiracao propria
- associado a dispositivo, IP e User-Agent
- pode estar ligado a um access token especifico
- rodado a cada refresh bem sucedido
- revogavel individualmente ou globalmente

### 5.5 Refresh

O refresh funciona assim:

- recebe um refresh token em plaintext do cliente
- faz hash e procura o registo guardado
- valida expiracao e revogacao
- valida que o access token associado permite refresh
- verifica contexto por IP e User-Agent conforme configuracao
- revoga o refresh token antigo
- apaga o access token associado
- emite novo access token e novo refresh token

Intencao de seguranca:

- tornar o refresh token de uso unico
- ligar a sessao ao contexto original quando configurado
- suportar rotacao e revogacao coerente

### 5.6 Logout

O logout suporta:

- apenas o dispositivo atual
- todos os dispositivos, quando o token tem ability para isso

No logout local:

- revoga o access token atual
- revoga refresh tokens coerentes com esse access token ou contexto

No logout global:

- revoga todos os access tokens do utilizador
- revoga todos os refresh tokens do utilizador

### 5.7 Password reset

O reset de password existe em dois endpoints:

- `POST /api/forgot-password`
- `POST /api/reset-password`

O primeiro pede o envio do link.
O segundo consome o token e define a nova password.

Depois de um reset bem sucedido, o sistema:

- revoga tokens antigos
- invalida desafios MFA pendentes

Isto e importante porque mudar a password deve encerrar caminhos antigos e pendentes de autenticacao.

### 5.8 Verificacao de email

O sistema suporta:

- `GET /api/email/verify/{id}/{hash}`
- `POST /api/email/verification-notification`

Quando `require_verified_email` esta ativo em [config/security.php](config/security.php), o login efetivo depende dessa verificacao.

## 6. Modelo de Autorizacao

A autorizacao usa camadas complementares.

### 6.1 Roles

Os papeis de utilizador estao definidos em [app/Enums/Role.php](app/Enums/Role.php).

Na pratica, distinguem perfis como utilizador normal e administrador.

### 6.2 Abilities ou scopes do token

O access token recebe abilities que limitam o que aquele token especifico pode fazer.

Exemplos usados nas rotas:

- `mfa:manage`
- `admin:users:read`
- `audit:read`
- `users:self:read`
- `users:tenant:read`
- `users:all:read`

Isto permite que dois tokens do mesmo utilizador tenham poderes diferentes, dependendo do contexto em que foram emitidos.

### 6.3 Policies

`GET /api/users/{user}` nao depende apenas de abilities. Usa tambem a `UserPolicy` em [app/Policies/UserPolicy.php](app/Policies/UserPolicy.php).

Regras atuais:

- um utilizador pode ver a si proprio
- um admin pode ver outro utilizador apenas se ambos pertencerem ao mesmo tenant

### 6.4 Escopo por tenant

Os endpoints administrativos em [app/Http/Controllers/UserController.php](app/Http/Controllers/UserController.php) e [app/Http/Controllers/AuthAuditLogController.php](app/Http/Controllers/AuthAuditLogController.php) fazem scope das queries por `tenant_id`.

O endpoint [app/Http/Controllers/DashboardController.php](app/Http/Controllers/DashboardController.php) no modo administrativo segue a mesma logica: o resumo devolvido e sempre calculado a partir do tenant do admin autenticado, sem abrir visibilidade para tenants externos.

Intencao de seguranca:

- evitar enumeracao cross-tenant
- evitar visibilidade cross-tenant de logs
- impor localidade de tenant mesmo em administracao

## 7. Modelo de Resposta e Exposicao de Dados

A API usa JSON resources para moldar a resposta.

Comportamentos importantes:

- o output geral de utilizador usa [app/Http/Resources/UserResource.php](app/Http/Resources/UserResource.php)
- o output administrativo de utilizador usa [app/Http/Resources/AdminUserResource.php](app/Http/Resources/AdminUserResource.php)
- a paginacao administrativa usa [app/Http/Resources/AdminUserCollection.php](app/Http/Resources/AdminUserCollection.php)
- o output de autenticacao usa [app/Http/Resources/AuthResponseResource.php](app/Http/Resources/AuthResponseResource.php)
- mensagens genericas usam [app/Http/Resources/MessageResource.php](app/Http/Resources/MessageResource.php)
- audit logs usam [app/Http/Resources/AuthAuditLogResource.php](app/Http/Resources/AuthAuditLogResource.php), [app/Http/Resources/AdminAuthAuditLogResource.php](app/Http/Resources/AdminAuthAuditLogResource.php) e [app/Http/Resources/AuthAuditLogCollection.php](app/Http/Resources/AuthAuditLogCollection.php)

Intencao de seguranca:

- evitar exposicao acidental de detalhes internos
- estabilizar o contrato externo
- permitir sanitizacao de metadata e apresentacao segura em respostas administrativas

## 8. Controlos de Seguranca e Anti-Abuso

### 8.1 Rate limiting

Os named rate limiters estao em [app/Providers/AppServiceProvider.php](app/Providers/AppServiceProvider.php).

Protecoes atuais:

- limitador global da API
- limitador de login por email mais IP
- limitador de login por IP
- limitador de registo por IP
- limitador de refresh por IP
- limitador de rotas protegidas por utilizador autenticado ou IP
- limitador de reenvio de verificacao por email mais IP
- limitador de envio de reset por email mais IP
- limitador de submissao de reset por email mais IP
- limitador de verificacao MFA por IP mais challenge token

### 8.2 Blacklisting e cooldowns

Controlos em cache no [app/Http/Controllers/AuthController.php](app/Http/Controllers/AuthController.php):

- threshold e periodo de blacklist para login
- contador de tentativas MFA
- cooldown para reenvio de verificacao
- cooldown para envio de reset de password
- janela de deduplicacao de audit log para eventos ruidosos

### 8.3 Tamanho de payload

O middleware [app/Http/Middleware/EnsureJsonPayloadWithinLimit.php](app/Http/Middleware/EnsureJsonPayloadWithinLimit.php) aplica:

- limite de tamanho por request
- medicao real do body
- controlo sobre requests chunked

### 8.4 Headers defensivos e anti-cache

O sistema protege o transporte de duas formas:

- respostas sensiveis com tokens recebem `Cache-Control: no-store`, `Pragma: no-cache` e `Expires: 0`
- todas as respostas da API recebem headers defensivos via [app/Http/Middleware/AddApiSecurityHeaders.php](app/Http/Middleware/AddApiSecurityHeaders.php)

### 8.5 Audit logging

O sistema regista eventos como login, falhas, logout, MFA e anomalias de contexto em audit logs, com deduplicacao para alguns eventos ruidosos.

### 8.6 Configuracao de seguranca

Os knobs de seguranca especificos da aplicacao estao centralizados em [config/security.php](config/security.php).

Valores importantes:

- TTL do access token
- TTL do refresh token
- numero maximo de access tokens ativos
- numero maximo de refresh tokens ativos
- tamanho maximo do payload
- politica para requests chunked
- valores de rate limit por fluxo
- regras de mesmo IP e mesmo User-Agent para refresh
- regras de mesmo IP e mesmo User-Agent para MFA
- obrigatoriedade de verificacao de email

O comportamento do Sanctum esta em [config/sanctum.php](config/sanctum.php).

Correcao importante feita:

- a lista default de hosts `stateful` passou a separar corretamente `::1` do URL atual da aplicacao

## 9. Vulnerabilidades Descobertas Durante a Revisao

Esta secao documenta problemas concretos encontrados durante a revisao.

### 9.1 O desafio MFA continuava valido apos reset de password

Severidade: Alta

Problema:

- um utilizador podia iniciar login, receber um desafio MFA e depois fazer reset da password
- o reset revogava access tokens e refresh tokens, mas o desafio MFA pendente continuava a existir
- com challenge token e codigo, ainda era possivel completar MFA depois da mudanca de password

Porque era importante:

- um reset de password deve terminar caminhos ativos e pendentes de autenticacao
- manter o desafio vivo violava essa expectativa

Correcao implementada:

- um reset de password bem sucedido passa agora a apagar desafios MFA pendentes em [app/Http/Controllers/PasswordResetController.php](app/Http/Controllers/PasswordResetController.php)

Validacao:

- `test_password_reset_invalidates_outstanding_mfa_challenges`

### 9.2 O desafio MFA nao estava ligado ao contexto original do login

Severidade: Alta a Media, dependendo do deployment

Problema:

- os desafios MFA guardavam IP e User-Agent
- a verificacao originalmente confirmava apenas challenge token e codigo
- challenge token roubado e codigo roubado podiam ser usados a partir de outro contexto

Porque era importante:

- o MFA deve aumentar a garantia, nao apenas adicionar mais um segredo
- sem validacao de contexto, o risco de replay permanecia elevado

Correcao implementada:

- foi adicionado `mfaChallengeContextMismatch()` em [app/Http/Controllers/AuthController.php](app/Http/Controllers/AuthController.php)
- a verificacao compara IP e User-Agent guardados versus os da request
- em caso de mismatch, o desafio e consumido e rejeitado

Validacao:

- `test_mfa_verification_rejects_user_agent_mismatch_and_consumes_challenge`

### 9.3 A defesa de tamanho de payload confiava apenas em headers declarados

Severidade: Media

Problema:

- o middleware confiava originalmente em `Content-Length` e `Transfer-Encoding`
- nao media o tamanho real do body
- requests malformadas ou alteradas podiam contornar o limite pretendido

Porque era importante:

- o controlo existe para reduzir abuso e exaustao de recursos
- confiar apenas em metadata declarada pelo cliente nao e suficiente

Correcao implementada:

- foi adicionada medicao real do body com `strlen($request->getContent())` em [app/Http/Middleware/EnsureJsonPayloadWithinLimit.php](app/Http/Middleware/EnsureJsonPayloadWithinLimit.php)

Validacao:

- `test_rejects_oversized_requests_based_on_actual_body_size_when_length_is_missing`

### 9.4 Respostas com tokens sensiveis podiam ser colocadas em cache

Severidade: Media

Problema:

- respostas com `access_token`, `refresh_token` ou `challenge_token` nao desativavam explicitamente o cache
- proxies ou clientes partilhados podiam reter respostas sensiveis

Porque era importante:

- fugas de tokens por cache sao realisticamente exploraveis
- respostas sensiveis devem ser nao-cacheaveis

Correcao implementada:

- foi adicionado `preventSensitiveCaching()` em [app/Http/Controllers/AuthController.php](app/Http/Controllers/AuthController.php)
- as respostas sensiveis passam agora a incluir `Cache-Control: no-store`, `Pragma: no-cache` e `Expires: 0`

Validacao:

- `test_login_response_with_tokens_is_marked_no_store`
- `test_mfa_challenge_response_is_marked_no_store`
- `test_mfa_enabled_user_must_verify_code_before_getting_tokens`

### 9.5 O token de reset de password estava exposto na query string

Severidade: Media

Problema:

- o URL de reset usava originalmente `?token=...&email=...`
- query strings vazam com mais facilidade para historico, logs, observabilidade e referrer

Porque era importante:

- tokens de reset sao credenciais de uso unico
- nao devem estar na parte do URL com maior propensao a fuga quando isso pode ser evitado

Correcao implementada:

- os links de reset passam agora a usar fragmento de URL na forma `#token=...&email=...` em [app/Providers/AppServiceProvider.php](app/Providers/AppServiceProvider.php)

Validacao:

- `test_can_send_and_complete_password_reset`

### 9.6 Os stateful domains default do Sanctum estavam concatenados incorretamente

Severidade: Baixa a Media, problema operacional

Problema:

- a lista default de hosts concatenava `::1` e o URL atual da aplicacao sem virgula
- isso produzia defaults malformados para stateful domains

Porque era importante:

- defaults incorretos podem levar equipas a configurar mal a autenticacao SPA
- isso tambem complica troubleshooting operacional

Correcao implementada:

- o format string default em [config/sanctum.php](config/sanctum.php) usa agora `'%s,%s'`

Validacao:

- `test_sanctum_default_stateful_domains_are_split_correctly`

### 9.7 As respostas da API nao tinham headers defensivos orientados para browser

Severidade: Baixa a Media, hardening

Problema:

- a API nao emitia de forma consistente headers como `nosniff`, bloqueio de frame e restricoes de referrer

Porque era importante:

- mesmo APIs beneficiam de headers defensivos, especialmente quando sao consumidas por browsers ou gateways partilhados

Correcao implementada:

- foi adicionado [app/Http/Middleware/AddApiSecurityHeaders.php](app/Http/Middleware/AddApiSecurityHeaders.php)
- a middleware foi registada para as rotas da API em [bootstrap/app.php](bootstrap/app.php)

Validacao:

- `test_api_responses_include_defensive_security_headers`

## 10. Raciocinio de Desenho por Tras das Correcoes

### 10.1 Corrigir a maquina de estados da autenticacao, nao apenas o sintoma

Para MFA e reset de password, o objetivo nao foi remendar apenas um codigo de resposta. O objetivo foi tornar coerente todo o ciclo de vida da autenticacao:

- o reset de password invalida todos os caminhos relevantes de continuacao
- os desafios MFA sao de uso unico e conscientes de contexto
- os tokens sao rodados e revogados de forma atomica

### 10.2 Preferir invalidacao perante contexto suspeito

Quando o sistema deteta mismatch entre o contexto guardado e o contexto atual do cliente, consome o desafio MFA em vez de o deixar reutilizavel. Isto reduz o valor de replay apos atividade suspeita.

### 10.3 Manter comportamento generico quando isso reduz enumeracao

A API devolve respostas genericas em fluxos sensiveis a existencia de conta, como colisoes de registo, reenvio de verificacao e envio de link de reset.

### 10.4 Manter controlos configuraveis sem enfraquecer defaults seguros

Alguns controlos sao configuraveis porque os deployments diferem, mas os defaults permanecem defensivos:

- verificacao de email obrigatoria por default
- binding de refresh token a User-Agent ativo por default
- binding de desafio MFA a User-Agent ativo por default
- request bodies chunked desativados por default

### 10.5 Adicionar testes por classe de bug, nao apenas por endpoint

A validacao foi orientada por cenarios adversariais:

- caminhos normais de sucesso
- caminhos de abuso
- comportamento de replay
- invalidacao apos reset
- protecoes ao nivel de headers
- corretude de configuracao

## 11. Validacao, Testes e Documentacao Viva

### 11.1 Cobertura de testes

A revisao apoiou-se e estendeu a suite de testes em:

- [tests/Feature/AuthApiTest.php](tests/Feature/AuthApiTest.php)
- [tests/Feature/SecuritySurfaceTest.php](tests/Feature/SecuritySurfaceTest.php)
- [tests/Unit/EnsureJsonPayloadWithinLimitTest.php](tests/Unit/EnsureJsonPayloadWithinLimitTest.php)

Cenarios cobertos incluem:

- role injection bloqueado no registo
- rate limiting no login
- acesso autenticado ao dashboard seguro
- bloqueio do dashboard sem autenticacao
- bloqueio do dashboard admin para utilizador sem role `admin`
- acesso ao dashboard admin apenas com role e ability corretas
- rotacao de refresh token
- rejeicao de context mismatch no refresh token
- binding opcional por IP em refresh tokens
- comportamento de revogacao no logout
- enforcement de email verificado
- sucesso no reset de password e falha generica sem fuga de detalhe
- enforcement de abilities e policies
- comportamento de blacklist no login
- caminho de sucesso do MFA
- bloqueio do MFA apos numero maximo de tentativas falhadas
- rejeicao de context mismatch no MFA
- invalidacao de desafios MFA no reset de password
- normalizacao de email no registo
- rejeicao de transfer encoding chunked
- cooldown no reenvio de verificacao
- cooldown no email de reset de password
- deduplicacao de audit log
- visibilidade admin de audit logs com escopo por tenant
- headers anti-cache em respostas sensiveis de autenticacao
- headers defensivos globais na API
- corretude dos stateful domains default do Sanctum

Estado final da validacao focada:

- 32 testes passaram
- 186 assertions passaram

### 11.2 OpenAPI e documentacao executavel

O projeto contem um inicio de documentacao OpenAPI em [openapi.yaml](openapi.yaml).

Isso ajuda a:

- comunicar o contrato da API
- documentar autenticacao bearer
- facilitar Swagger ou tooling semelhante
- alinhar backend, frontend e QA

Ao mesmo tempo, a suite de testes funciona como documentacao executavel do comportamento esperado.

## 12. Postura Atual de Seguranca

### 12.1 Pontos fortes

- politica forte de password
- login condicionado a verificacao de email
- MFA com hash do codigo e hash do challenge token
- tracking e lockout de tentativas MFA
- rotacao de refresh token
- binding opcional de contexto para refresh e MFA
- autorizacao consciente de tenant
- listagens admin com escopo por tenant
- audit logging deduplicado para eventos ruidosos
- enforcement do tamanho real do body
- headers de resposta defensivos
- respostas sensiveis marcadas como `no-store`

### 12.2 Consideracoes residuais

- se `APP_DEBUG=true` em producao, a divulgacao de erros do framework continua perigosa
- se o mail transport estiver configurado para `log` fora de desenvolvimento, codigos MFA e links de reset podem vazar para logs
- se `refresh_token_require_same_ip` estiver ativo em ambientes com proxies instaveis ou NAT movel, a fiabilidade do refresh pode degradar-se
- se o frontend reescrever fragments de reset em URLs ou logs, pode reintroduzir fuga do token

## 13. Checklist Recomendado para Producao

- definir `APP_DEBUG=false`
- usar apenas HTTPS
- configurar corretamente trusted proxies
- definir um mail transport seguro para producao
- definir `FRONTEND_URL` explicitamente
- rever `SANCTUM_STATEFUL_DOMAINS` explicitamente em vez de depender apenas dos defaults
- manter `REQUIRE_VERIFIED_EMAIL=true` salvo excecao de negocio justificada
- manter `MFA_CHALLENGE_REQUIRE_SAME_USER_AGENT=true`
- rever se `REFRESH_TOKEN_REQUIRE_SAME_IP` faz sentido para o deployment
- monitorizar eventos como `login_failed`, `login_blacklisted`, `mfa_failed`, `mfa_locked`, `mfa_context_mismatch` e `refresh_context_mismatch`

## 14. Mapa de Ficheiros Relevantes

Ficheiros nucleares envolvidos no desenho final da API e da seguranca:

- [routes/api.php](routes/api.php)
- [bootstrap/app.php](bootstrap/app.php)
- [app/Http/Controllers/AuthController.php](app/Http/Controllers/AuthController.php)
- [app/Http/Controllers/DashboardController.php](app/Http/Controllers/DashboardController.php)
- [app/Http/Controllers/PasswordResetController.php](app/Http/Controllers/PasswordResetController.php)
- [app/Http/Controllers/UserController.php](app/Http/Controllers/UserController.php)
- [app/Http/Controllers/AuthAuditLogController.php](app/Http/Controllers/AuthAuditLogController.php)
- [app/Http/Middleware/EnsureJsonPayloadWithinLimit.php](app/Http/Middleware/EnsureJsonPayloadWithinLimit.php)
- [app/Http/Middleware/EnsureUserRole.php](app/Http/Middleware/EnsureUserRole.php)
- [app/Http/Middleware/AddApiSecurityHeaders.php](app/Http/Middleware/AddApiSecurityHeaders.php)
- [app/Models/User.php](app/Models/User.php)
- [app/Models/RefreshToken.php](app/Models/RefreshToken.php)
- [app/Models/MfaChallenge.php](app/Models/MfaChallenge.php)
- [app/Models/AuthAuditLog.php](app/Models/AuthAuditLog.php)
- [app/Models/Tenant.php](app/Models/Tenant.php)
- [app/Policies/UserPolicy.php](app/Policies/UserPolicy.php)
- [app/Providers/AppServiceProvider.php](app/Providers/AppServiceProvider.php)
- [config/security.php](config/security.php)
- [config/sanctum.php](config/sanctum.php)
- [config/auth.php](config/auth.php)
- [config/cors.php](config/cors.php)
- [config/mail.php](config/mail.php)
- [openapi.yaml](openapi.yaml)
- [tests/Feature/AuthApiTest.php](tests/Feature/AuthApiTest.php)
- [tests/Feature/SecuritySurfaceTest.php](tests/Feature/SecuritySurfaceTest.php)
- [tests/Unit/EnsureJsonPayloadWithinLimitTest.php](tests/Unit/EnsureJsonPayloadWithinLimitTest.php)

## 15. Resumo Final

Em termos simples, esta aplicacao e hoje uma API Laravel de autenticacao e administracao com foco forte em seguranca.

Ela:

- usa JSON como interface principal
- usa Sanctum para access tokens
- usa refresh tokens proprios com rotacao
- nao depende de session tradicional como mecanismo principal de autenticacao da API
- protege endpoints com auth, abilities, roles e policies
- aplica MFA, verificacao de email, reset de password e auditoria
- isola utilizadores por tenant nas operacoes sensiveis
- expoe recursos administrativos paginados
- documenta o contrato e valida o comportamento com testes

Portanto, quando se pergunta se esta API usa sessions ou tokens, a resposta operacional e:

- o framework continua com suporte a sessions
- a infraestrutura pode coexistir com cenarios stateful do Laravel
- mas o desenho desta API, tal como foi construido e endurecido aqui, e claramente centrado em tokens, refresh rotation, bearer auth e controlos explicitos por request

Essa e a forma correta de entender o sistema como um todo.
