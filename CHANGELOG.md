# Changelog

## Não lançado

- **detect:** palavra com acento sob rótulo de token, chave ou secret deixa de virar segredo, como já acontecia com palavra sem acento.
- **hook:** o bloco de contexto que o bot (segsclaw) põe no início de cada turno deixa de ser lido como fala do usuário (#68). O corte vai da linha `[CONTEXTO DO SISTEMA PARA ESTE TURNO.`, só no início do prompt, até a primeira `<user_message>`. Risco aceito: prompt que começa com essa abertura e não tem `<user_message>` fica sem leitura até o fim.
