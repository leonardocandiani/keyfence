# Changelog

## Não lançado

- **detect:** senha sob rótulo de senha com poucos caracteres distintos (cerca de 1 em 1000 senhas sorteadas de 8 caracteres) passava em arquivo e em markdown. O piso de entropia desse rótulo agora só descarta preenchimento de um caractere só.
- **hook:** o bloco de contexto que o bot (segsclaw) põe no início de cada turno deixa de ser lido como fala do usuário (#68). O corte vai da linha `[CONTEXTO DO SISTEMA PARA ESTE TURNO.`, só no início do prompt, até a primeira `<user_message>`. Risco aceito: prompt que começa com essa abertura e não tem `<user_message>` fica sem leitura até o fim.
