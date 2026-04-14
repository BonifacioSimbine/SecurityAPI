# Securityy

A Securityy e uma API em Laravel 13 para autenticacao, acesso a utilizadores com escopo por tenant, audit logging, verificacao de email, reset de password, MFA e rotacao de refresh tokens.

## Documentacao Principal

- Documentacao tecnica e de seguranca detalhada: [API_SECURITY_DOCUMENTATION.md](API_SECURITY_DOCUMENTATION.md)
- Descricao OpenAPI: [openapi.yaml](openapi.yaml)

## Funcionalidades Principais

- Registo de utilizadores com regras fortes de password
- Fluxo de verificacao de email
- Login com desafio MFA opcional
- Dashboard seguro para utilizador autenticado
- Dashboard administrativo com controlo por role e ability
- Rotacao de refresh tokens com validacao de contexto
- Reset de password com invalidacao de tokens
- Acesso a utilizadores com escopo por tenant
- Acesso admin a audit logs com escopo por tenant
- Throttling da API e controlos anti-abuso
- Headers defensivos nas respostas da API

## Rotas Principais

- `POST /api/register`
- `POST /api/login`
- `POST /api/mfa/verify`
- `POST /api/refresh`
- `POST /api/forgot-password`
- `POST /api/reset-password`
- `POST /api/email/verification-notification`
- `GET /api/email/verify/{id}/{hash}`
- `POST /api/logout`
- `GET /api/me`
- `GET /api/dashboard`
- `GET /api/admin/dashboard`
- `POST /api/mfa/enable`
- `POST /api/mfa/disable`
- `GET /api/users/{user}`
- `GET /api/admin/users`
- `GET /api/admin/audit-logs`

## Desenvolvimento

### Instalar dependencias

```bash
composer install
npm install
```

### Preparar ambiente

```bash
cp .env.example .env
php artisan key:generate
php artisan migrate
```

### Executar testes

```bash
php artisan test
```

### Suite focada de regressao de seguranca

```bash
php artisan test tests/Feature/AuthApiTest.php tests/Feature/SecuritySurfaceTest.php tests/Unit/EnsureJsonPayloadWithinLimitTest.php
```

## Notas de Seguranca

- As respostas sensiveis de autenticacao estao marcadas como `no-store`
- Os links de reset de password usam fragmento de URL em vez de query string para o token de reset
- Os fluxos de MFA e refresh suportam verificacoes de binding de contexto
- Os limites do body da request sao aplicados tanto ao comprimento declarado como ao comprimento real
- As respostas da API incluem headers defensivos de seguranca

Para a explicacao completa da arquitetura, dos riscos encontrados, das correcoes aplicadas e do racional das decisoes, ver [API_SECURITY_DOCUMENTATION.md](API_SECURITY_DOCUMENTATION.md).
