# Changelog

## Não lançado

- **hook:** valor adivinhado pelo classificador de fundo não substitui valor já guardado no cofre: ganha registro com sufixo (`-2`). Captura direta da mensagem continua rotacionando. Custo aceito: senha trocada que só o classificador reconhece passa a viver ao lado da antiga.
- **hook:** o bloco de contexto que o bot (segsclaw) põe no início de cada turno deixa de ser lido como fala do usuário (#68). O corte vai da linha `[CONTEXTO DO SISTEMA PARA ESTE TURNO.`, só no início do prompt, até a primeira `<user_message>`. Risco aceito: prompt que começa com essa abertura e não tem `<user_message>` fica sem leitura até o fim.
