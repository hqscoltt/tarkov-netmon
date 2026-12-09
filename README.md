# Tarkov NetMon

Diagnóstico de rede **passivo** para Escape from Tarkov no Windows. Ele descobre sozinho o servidor de cada raid, mede perda e latência **salto a salto** em paralelo e diz **em que ponto do caminho a perda começa a persistir**.

- Sem admin, sem instalar nada: PowerShell 5.1, que já vem no Windows 10/11.
- **Seguro com o BattlEye**: não lê memória do jogo, não injeta nada e não usa hook de teclado. Só lê os arquivos de log que o próprio jogo grava e manda ping.
- Processo leve, em prioridade baixa (cerca de 10 a 15 pings por segundo).

## Como usar

1. Baixe o repositório (botão **Code → Download ZIP**) e extraia numa pasta.
2. **Antes de abrir o jogo**, dê dois cliques em `iniciar.cmd`. Uma janela do monitor fica aberta.
3. Jogue normalmente. A cada raid, o monitor:
   - detecta o servidor (IP, porta, mapa e região) pelo log do jogo;
   - roda um traceroute;
   - sonda 1x por segundo, em paralelo, o gateway, cada salto e o servidor.
4. Sentiu travamento? Abra `marcar.cmd` (de preferência num segundo monitor) e clique em **TRAVOU AGORA**. Também dá para marcar depois, com **foi há 15/30/60 s**.
5. No fim, feche a janela do monitor (ou aperte Ctrl+C). Tudo fica na pasta `dados\`.

Quer ver as raids dos últimos dias sem ter rodado o monitor? Use `historico.cmd`. Ele lista servidor, RTT e perda **medidos pelo próprio jogo** em cada raid, lidos dos logs do Tarkov.

## Arquivos gerados (`dados\`)

| Arquivo | O que é |
|---|---|
| `netmon_<data>.csv` | Uma linha por alvo por segundo: `timestamp, em_raid, raid_sid, mapa, servidor_ip, servidor_porta, salto, tipo, ip, rtt_ms, perdido, perda_60s_pct, evento` (decimais com ponto) |
| `relatorio_<data>_<mapa>_<ip>.txt` | Relatório por raid: caminho completo, perda/latência por salto, veredito, linha do tempo por minuto e análise de cada marca de travamento |
| `resumo_netmon_<data>.txt` | Uma linha por raid: qual teve degradação e a partir de qual salto |
| `marcas.txt` | Os instantes que você marcou |
| `historico_jogo.csv` | Saída do `historico.cmd` |

Para refazer os relatórios de um CSV:

```powershell
powershell -ExecutionPolicy Bypass -File .\tarkov-netmon.ps1 -Report .\dados\netmon_2026-12-09_18-00.csv
```

## Como ler o relatório (importante)

Roteadores de trânsito **limitam a taxa de resposta ICMP**. É comum um salto intermediário mostrar 99% ou 100% de perda sem descartar nada de verdade.

**Perda num salto intermediário só conta se persistir em todos os saltos seguintes até o destino. O número que vale é o do último salto.**

Por isso o relatório:

- marca como `limite ICMP - ignorar` o salto cuja perda é bem maior que a de todos os saltos seguintes. Exemplo: 99,96% num salto, 0,60% no próximo, 1,12% no destino;
- aponta `<< ORIGEM DA PERDA` no primeiro salto confiável a partir do qual a perda persiste até o destino, e informa o último salto limpo antes dele. A perda entra entre esses dois;
- se a perda já aparece no **gateway**, o problema é local: Wi-Fi, cabo, roteador ou PC;
- mostra também a perda **medida pelo jogo** no UDP real. Se o jogo vê perda e o ICMP está limpo, o caminho pode estar tratando UDP de forma diferente.

## Como funciona a descoberta do servidor

O tráfego da raid é UDP, e o `netstat` não mostra o endereço remoto. Por outro lado, o próprio Tarkov grava em `Logs\log_*\*application_000.log` uma linha assim:

```
TRACE-NetworkGameCreate profileStatus: '... Ip: 45.134.141.172, Port: 17022, Location: Interchange, Sid: br-spl02lgs013_...'
```

No fim da conexão, o `network-connection_000.log` grava `Statistics (... rtt: 24.375, lose: 0.013 ...)`, em que `lose` é uma fração (0,013 = 1,3%). O monitor acompanha esses arquivos em tempo real, sem precisar de admin nem de captura de pacotes. A pasta de logs é encontrada pelo registro do Windows. Se o jogo estiver em outro lugar, use `-LogsDir "D:\...\Escape from Tarkov\Logs"`.

## Opções

| Parâmetro | Padrão | Descrição |
|---|---|---|
| `-LogsDir` | automático | Pasta `Logs` do Tarkov |
| `-OutDir` | `.\dados` | Onde salvar CSV e relatórios |
| `-LossThreshold` | `0.5` | % de perda no último salto a partir da qual a raid conta como degradada |
| `-TimeoutMs` | `900` | Tempo limite de cada ping |
| `-Historico [-Desde 2026-12-01]` | | Lista raids passadas pelos logs do jogo |
| `-TestTarget 1.1.1.1 -TestSeconds 30` | | Simula uma raid para testar a ferramenta |

## Limitações

- O traceroute roda uma vez no início da raid. Se a rota mudar no meio, os saltos novos não são sondados.
- Servidores que não respondem a ICMP: vale o último salto que responde, mais a perda UDP medida pelo jogo.
- A sondagem é ICMP. Mandar UDP para a porta do servidor do jogo não daria resposta, porque o servidor ignora pacotes que não são do jogo. A medida UDP real vem do log do próprio jogo.
