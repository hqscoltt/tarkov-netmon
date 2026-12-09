# Tarkov NetMon

Diagnóstico de rede **passivo** para Escape from Tarkov no Windows. Ele descobre sozinho o servidor de cada raid, mede perda e latência **salto a salto** em paralelo e diz **em que ponto do caminho a perda começa a persistir**.

- Não precisa instalar nada: PowerShell 5.1, que já vem no Windows 10/11.
- **Seguro com o BattlEye**: não lê memória do jogo, não injeta nada e não usa hook de teclado. Só lê os arquivos de log que o próprio jogo grava e manda ping.
- Processo leve, em prioridade baixa (cerca de 15 a 20 pings por segundo).
- **Abre como administrador**: o `iniciar.cmd` pede o UAC uma vez e se reabre elevado, para o `w32tm /resync` funcionar direto. Se você recusar, nada abre; nesse caso rode `tarkov-netmon.ps1` direto. Sem admin, ele funciona igual, mas não sincroniza o relógio e registra só o deslocamento.
- **Pode abrir com o jogo já aberto**: o monitor lê o log atual do Tarkov e, se você já estiver numa raid, começa a medir na hora.

## Como usar

1. Baixe o repositório (botão **Code → Download ZIP**) e extraia numa pasta.
2. **Antes de abrir o jogo**, dê dois cliques em `iniciar.cmd`. A janela do monitor abre e o **painel web ao vivo** abre no navegador (http://localhost:8765/).
3. Jogue normalmente. O monitor sonda **sempre**, 1x por segundo, o gateway e as **referências fixas** (provedor e internet). A cada raid, ele também:
   - detecta o servidor (IP, porta, mapa e região) pelo log do jogo;
   - roda um traceroute;
   - sonda em paralelo cada salto do caminho e o servidor.
4. Sentiu travamento? Clique em **TRAVOU AGORA** no painel web ou no `marcar.cmd`, de preferência num segundo monitor. Também dá para marcar depois, com **foi há 15/30/60 s**.
5. No fim, feche a janela do monitor (ou aperte Ctrl+C). Tudo fica na pasta `dados\`.

## Painel web ao vivo

O painel em http://localhost:8765/ só pode ser aberto no próprio PC e é atualizado a cada segundo. Ele mostra:

- se você está em raid, o mapa e o servidor;
- o veredito do caminho e o da última milha, sempre sobre os últimos 60 s;
- cada alvo com RTT, perda nos últimos 60 s e um gráfico dos últimos 120 s, com as perdas em vermelho;
- o meio de conexão (cabo ou Wi-Fi), o status do relógio, os eventos do jogo e as raids já fechadas;
- os botões de marcar travamento.

Para usar outra porta, rode com `-WebPort 9000`. Para desligar o painel, use `-WebPort 0`. Para não abrir o navegador sozinho, use `-NoBrowser`.

## Referências fixas (última milha)

Além do caminho da raid, o monitor sonda **sempre**, dentro e fora de raid:

| Alvo | Para quê |
|---|---|
| gateway (detectado sozinho) | rede de casa |
| `172.31.255.90`, `170.238.151.0`, `170.238.151.1` | servidor de monitoramento e bordas do provedor (`-RefProvedor`) |
| `8.8.8.8`, `1.1.1.1` | referência externa (`-RefExterno`) |

Os IPs padrão do provedor são da **MGP Telecom (AS263589)**: para clientes da MGP, funciona direto, sem configurar nada. **Se o seu provedor for outro**, troque pelos IPs do seu, por exemplo:

```powershell
.\tarkov-netmon.ps1 -RefProvedor 10.0.0.1,200.0.0.1
```

Como o relatório e o painel leem o resultado:

- **perda no gateway**: o problema é na rede de casa;
- **gateway limpo e perda até o provedor**: o problema é na **última milha**, não no trânsito;
- **provedor limpo e perda só nas referências externas**: o problema está além do provedor.

Em cada grupo vale a **menor** perda entre os alvos que respondem, porque um alvo isolado pode estar limitando o ICMP.

## Dono de cada IP (ASN e organização, via RDAP)

Ao lado de cada salto, o relatório mostra o **ASN e a organização** donos do IP, consultados em `https://rdap.org/ip/<ip>`. O rdap.org redireciona para o registro certo: registro.br, LACNIC, ARIN, RIPE ou APNIC. Depois da tabela vem a seção **FRONTEIRAS ENTRE REDES**, que agrupa os saltos por ASN e mostra onde uma rede termina e a próxima começa. O IX.br (AS26162, NIC.BR/PTT) aparece marcado como `[IX.br]`. Exemplo:

```
  saltos 1-4   privado (sem dono publico)
  salto 5      AS263589 MGP TELECOM
  salto 6      privado (CGNAT, sem dono publico)
  saltos 7-8   AS14282 LGTEL61 INTERNET LTDA / ONN MULTIMIDIA LTDA
  salto 9      AS26162 Núcleo de Inf. e Coord. do Ponto BR - NIC.BR [IX.br]
  salto 10     AS? Cloudflare, Inc.
```

- **Uma consulta por IP**, guardada em `dados\rdap_cache.json` e reaproveitada nas raids seguintes. IPs privados e de CGNAT (10/8, 172.16/12, 192.168/16, 100.64/10) não são consultados.
- A consulta acontece no início da raid, durante a tela de carregamento, com limite de 20 s para nunca travar o monitor. O que faltar é completado quando o relatório é gerado. Se uma consulta falhar, ela é tentada de novo depois de 30 min e não entra no cache.
- `AS?` aparece quando o registro não informa o ASN no RDAP. O registro.br informa (`nicbr_autnum`); ARIN e APNIC muitas vezes não. A organização aparece mesmo assim.
- O painel web também mostra o dono de cada salto, lido do cache.

## Relógio e carimbos de tempo

- Na inicialização: `w32tm /resync` (pede admin uma vez) e a medição do deslocamento contra `a.st1.ntp.br`, antes e depois da sincronização. O resultado vai para o CSV (evento `RELOGIO`) e para o cabeçalho de cada relatório.
- **Todos os horários gravados estão em ISO 8601 com fuso explícito**, por exemplo `2026-12-09T21:54:03.120-03:00`. Isso vale para o CSV, os relatórios, as marcas e o histórico. A linha do tempo por minuto usa o mesmo formato, para cruzar com os dados do provedor.

## Meio de conexão

A cada minuto, o monitor registra se a conexão está em **cabo** ou **Wi-Fi** (evento `CONEXAO` no CSV). No Wi-Fi, ele grava SSID, banda, canal, RSSI, sinal, tipo de rádio e taxa negociada, lidos de `netsh wlan show interfaces`.

O cabeçalho do relatório diz explicitamente "**CABO em todas as amostras → Wi-Fi DESCARTADO**". Se houve Wi-Fi, ele lista todas as amostras.

Se o Windows exigir permissão de localização para o `netsh` mostrar o SSID, o relatório registra isso.

Quer ver as raids dos últimos dias sem ter rodado o monitor? Use `historico.cmd`. Ele lista servidor, RTT e perda **medidos pelo próprio jogo** em cada raid, lidos dos logs do Tarkov.

## Arquivos gerados (`dados\`)

| Arquivo | O que é |
|---|---|
| `netmon_<data>.csv` | Uma linha por alvo por segundo: `timestamp, em_raid, raid_sid, mapa, servidor_ip, servidor_porta, salto, tipo, ip, rtt_ms, perdido, perda_60s_pct, evento`. O `timestamp` está em ISO 8601 com fuso, os decimais usam ponto e `salto` vale `ref` nas referências fixas |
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
