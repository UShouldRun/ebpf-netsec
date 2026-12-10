# Guia de apresentação: hooks e conclusão

## Slide 4: Hook points (cerca de 3 min)

### Abertura

> "A mesma maquinaria do eBPF pode ser ligada a pontos muito diferentes do kernel. O ponto escolhido decide o que o programa consegue ver, o que consegue fazer e quanto custa cada decisão. Por isso, escolher o hook é uma decisão de segurança."

### O caminho de um pacote (desenhar ou apontar)

`XDP (driver) → alocação do sk_buff → tc → Netfilter → socket`

> "O XDP corre primeiro, no driver, sobre a frame em bruto. Depois, o kernel aloca um `sk_buff`, a estrutura de metadados desse pacote. A seguir vem o tc, antes dos hooks do Netfilter que usámos no Lab 3, e o socket fica no fim. Cada passo sabe mais sobre o pacote, mas também já gastou mais com ele."

### As outras linhas da tabela

> "Os hooks de cgroup e socket veem as operações de socket de um workload, como `connect` e `bind`. Os kprobes e tracepoints estão fora do caminho do pacote e observam funções do kernel, sobretudo para monitorização. O BPF LSM liga-se às verificações de permissões do kernel e devolve permitir ou negar."

### A regra

> "A regra é esta: ligamos o programa onde a informação de que precisamos passa a existir."

### Caso de uso A: DDoS

> "Num ataque DDoS, os pacotes de lixo podem ser identificados pelos bytes do cabeçalho, por isso o XDP já tem tudo o que precisa. O que decide é o custo por pacote. O XDP descarta antes de o `sk_buff` ser alocado, enquanto o tc paga essa alocação em cada pacote."

### Caso de uso B: controlo de contentores

> "Agora, a política: só o contentor de image-fetch pode ligar-se à rede do registry. A informação 'que contentor fez isto?' não existe no XDP e, além disso, um `connect` de saída nunca passa pelo XDP, porque este está no caminho de receção. A camada de socket tem o contexto do cgroup, por isso a decisão fica aí. O BPFContain leva esta ideia mais longe, até aos hooks LSM."

### Como escolher o hook numa pergunta nova

Responder sempre por esta ordem: "O evento é X, acontece em Y, logo o hook é Z."

| Evento a decidir | Onde acontece | Hook |
|---|---|---|
| Chegou um pacote e os cabeçalhos bastam | Driver | XDP |
| Pacote em que importa o contexto da stack ou a saída | Depois de existir o `sk_buff` | tc |
| Um workload faz uma operação de socket | Camada de socket | cgroup/socket |
| Observar o que faz uma função do kernel | Nessa função | kprobe/tracepoint |
| Um processo pede algo sensível e pode ser recusado | Verificação de permissões | BPF LSM |

Exemplo: "Um contentor não pode abrir `/etc/shadow`." O evento é abrir um ficheiro, não há pacote nem socket, e tem de ser negado, logo o hook é BPF LSM.

### O que convém saber

- **`sk_buff`:** pertence a um único pacote e é libertado com ele. Os contadores por origem ficam em maps.
- **Veredictos do XDP:** drop, pass, TX (reenviar pela mesma placa) e redirect. Não serve só para descartar.
- **cgroup:** mecanismo do Linux que agrupa processos. Os contentores assentam nele, e é por isso que identifica o workload.
- **kprobe vs tracepoint:** o kprobe liga-se a quase qualquer função do kernel, mas não é estável entre versões. O tracepoint é um evento fixo e estável.

### Perguntas prováveis

- **Porque não usar XDP para tudo?** "É barato em parte porque salta trabalho. Não tem conntrack, NAT nem identidade de processo, e as regras ESTABLISHED/RELATED do Lab 3 dependem desse tipo de estado."
- **O XDP para qualquer DDoS?** "Não. O pacote tem de chegar à máquina. O XDP protege o CPU do servidor, mas não ajuda se a ligação a montante já estiver saturada."
- **Os kprobes só observam?** "Sobretudo observam, mas o Tetragon usa `bpf_send_signal` e `bpf_override_return` a partir destes hooks para agir."

## Slide 9: Conclusão (cerca de 1 min)

> "Ficam três conclusões.
>
> Primeira: o hook é a decisão de segurança. A mesma maquinaria dá filtragem de pacotes no XDP, políticas por workload na camada de socket e controlo de permissões no BPF LSM. O que escolhe o hook é a pergunta a que queremos responder.
>
> Segunda: os sistemas de produção e de investigação são feitos das mesmas peças. O que os separa não é a capacidade, mas quem escreve a política e define a identidade.
>
> Terceira: o próprio substrato é superfície de ataque. O verificador é confiado, não provado: faz parte da TCB, e cresce à medida que o eBPF cresce. Além disso, os ataques entre contentores funcionam sem qualquer bug no kernel, porque os hooks de tracing não respeitam namespaces.
>
> No Assignment 2 vamos testar deteção com privilégios reduzidos, publicando todos os números, incluindo a taxa de falsos positivos.
>
> Obrigado. Alguma pergunta?"

### Cuidados

- **O slide diz "same bytecode":** dizer "a mesma maquinaria", porque cada programa é construído para um tipo de hook específico.
- **TCB:** "componentes que temos de assumir que funcionam como esperado" (Week 3, p. 5). Não significa provado formalmente.
- **Não exagerar a crítica:** TCB não quer dizer que a confiança seja injustificada (Week 3, p. 7). A preocupação é o tamanho e o crescimento do verificador.
- **O protótipo só deteta:** o kernel recolhe os dados, o detetor em user space decide e apenas levanta um alerta. Não bloqueia nada.

### Perguntas prováveis

- **Um verificador perfeito resolvia tudo?** "Não. No ataque de He et al., o verificador fez bem o seu trabalho. A defesa está na camada de privilégios."
- **O vosso detetor não tem os privilégios contra os quais avisam?** "Em parte, sim. `CAP_BPF` + `CAP_PERFMON` chegam para leituras e negação de serviço, mas bloqueiam `bpf_probe_write_user` e `bpf_map_get_fd_by_id` (He, pp. 4–5). O risco diminui, mas não desaparece."

