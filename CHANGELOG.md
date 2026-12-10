# Changelog

## Não lançado

- **detect:** `usuário@IPv4` (destino de ssh) deixa de ser candidato a segredo. Vale para login em minúsculas e só para marca por forma: valor que a mensagem apresenta com rótulo de senha segue protegido. Risco aceito: senha sem rótulo com a forma exata `login@IP` deixa de ser marcada.
- **hook:** o bloco de contexto que o bot (segsclaw) põe no início de cada turno deixa de ser lido como fala do usuário (#68). O corte vai da linha `[CONTEXTO DO SISTEMA PARA ESTE TURNO.`, só no início do prompt, até a primeira `<user_message>`. Risco aceito: prompt que começa com essa abertura e não tem `<user_message>` fica sem leitura até o fim.
