# Guia de Estudo: Ataques de Credenciais, Ferramentas Ofensivas, Governança e Resposta a Incidentes

Este documento é um estudo aprofundado e conceitual que consolida os conteúdos do módulo em formato de apostila de revisão. Ele conecta ataques baseados em autenticação, ecossistema do Kali Linux, fundamentos de pentest, governança e segurança na AWS e investigação de incidentes. Todo conteúdo foi aprendido no curso de cibersegurança da DIO + AWS.

---

## Sumário

1. [Fundamentos de Ataques Baseados em Credenciais](#1-fundamentos-de-ataques-baseados-em-credenciais)
2. [Ecossistema de Ferramentas no Kali Linux](#2-ecossistema-de-ferramentas-no-kali-linux)
3. [Preparação de Alvos, Wordlists e Enumeração](#3-preparação-de-alvos-wordlists-e-enumeração)
4. [Fundamentos de Pentest e Leitura de Cenários](#4-fundamentos-de-pentest-e-leitura-de-cenários)
5. [Ponte com Governança, Segurança e Telemetria na AWS](#5-ponte-com-governança-segurança-e-telemetria-na-aws)
6. [Investigação de Alertas, Hipóteses e Contenção](#6-investigação-de-alertas-hipóteses-e-contenção)
7. [Matriz Comparativa para Revisão Rápida](#7-matriz-comparativa-para-revisão-rápida)
---

## 1. Fundamentos de Ataques Baseados em Credenciais

Ataques baseados em credenciais exploram a premissa de que a autenticação é o elo mais frequente de falha em sistemas expostos ou mal configurados. Em vez de quebrar criptografia diretamente, eles abusam de senhas fracas, padrões previsíveis, reutilização entre serviços ou ausência de controles de contenção.

### Principais vetores e suas dinâmicas
* **Força bruta clássica:** tentativa sistemática ou massiva de combinações contra um alvo. Gera alto volume de requisições e forte assinatura em logs, o que facilita detecção, mas também pode causar negação de serviço acidental ou bloqueio de conta.
* **Ataque de dicionário:** substituição da aleatoriedade pura por listas curadas de palavras, termos comuns e variações morfológicas. Aumenta a eficiência estatística em relação à força bruta cega.
* **Password spraying:** inverte o eixo do ataque. Em vez de testar milhares de senhas em uma única conta (o que dispara *lockouts* por usuário), testa poucas senhas altamente prováveis (ex.: padrões corporativos sazonais) contra um grande conjunto de contas. Seu risco defensivo está na janela de tempo: cada conta recebe poucas falhas, exigindo correlação longitudinal.
* **Credential stuffing:** aproveita vazamentos externos de pares `usuário/senha` e os replica contra outros sistemas. Não depende de "adivinhar" senhas, mas da reutilização humana de credenciais.

### Por que o contexto importa na análise
Um mesmo volume de falhas de login significa coisas diferentes dependendo do protocolo (SSH, FTP, SMB, HTTP), da exposição (rede interna isolada vs. borda pública) e da política de bloqueio. Em auditoria, o foco não é apenas saber se uma tentativa ocorreu, mas entender **qual hipótese de acesso** ela representa.

---

## 2. Ecossistema de Ferramentas no Kali Linux

No módulo, as ferramentas aparecem como especializações de um mesmo problema — testar, auditar ou analisar autenticação — cada uma com trade-offs próprios.

### Categorias e papéis conceituais
* **Automação de protocolos de rede e autenticação remota (Hydra e Ncrack):** focadas em testar credenciais contra serviços de rede. Na leitura técnica, o valor está em compreender paralelismo, latência, respostas de autenticação e o impacto de *throttling* no servidor.
* **Quebra offline (John):** atua sobre material já capturado ou extraído (como *hashes*), deslocando o custo computacional para fora do alvo. Do ponto de vista defensivo, reforça a importância de algoritmos robustos de *hashing*, *salt* e proteção rigorosa de bases de credenciais.
* **Auditoria direcionada a CMS (WPScan):** concentra-se em especificidades do ecossistema WordPress (temas, plugins, enumeração de usuários e superfícies conhecidas), mostrando que aplicações web exigem conhecimento do *stack*, não apenas de portas.
* **Abordagem modular (Patator):** destaca a flexibilidade de combinar entradas e módulos quando fluxos de autenticação fogem do padrão simples.
* **Medusa e suas limitações:** usada para simular combinações de acesso em auditorias controladas. Suas limitações práticas — sensibilidade a *rate limiting*, fluxos com tokens anti-CSRF/sessão, instabilidade de rede e ruído — são parte essencial da análise, pois impedem confundir "ferramenta não encontrou senha" com "sistema invulnerável".

---

## 3. Preparação de Alvos, Wordlists e Enumeração

Uma auditoria madura separa **preparação de ambiente**, **construção de hipóteses de entrada** e **validação de acesso**.

### Isolamento e superfície de ataque
* **Ambientes controlados (ex.: Kali Linux e Metasploitable 2):** a separação de rede (como redes internas ou *host-only*) existe para impedir vazamento lateral e garantir reprodutibilidade.
* **Alcance do alvo:** antes de qualquer teste de credencial, entender quais serviços existem e como eles se comportam evita diagnósticos cegos.

### Wordlists e listas de usuários
* **Arquivos de usuários e senhas comuns:** representam o baseline de higiene de identidade (contas padrão, nomes administrativos, senhas triviais).
* **Wordlists contextuais:** refletem o domínio, idioma, políticas antigas ou padrões organizacionais. Em defesa, isso justifica listas de bloqueio de senhas proibidas e revisão de *onboarding*.

### Enumeração, cadeias de ataque e validação
* **Enumeração prévia:** identificar contas existentes reduz drasticamente o espaço de busca de um *password spraying*.
* **Ataques em cadeia:** na prática, incidentes reais raramente são um evento isolado; costumam encadear descoberta (ex.: enumeração SMB), tentativa de autenticação e validação de acesso (ex.: via `smbclient`).
* **Cenários corporativos mal configurados:** evidenciam como permissões permissivas, protocolos legados e ausência de segmentação transformam uma credencial fraca em comprometimento sistêmico.
* **Formulários web:** adicionam camadas de estado (cookies, redirecionamentos, proteções CSRF, WAF e *CAPTCHAs*) que alteram tanto a viabilidade da automação quanto a qualidade dos logs gerados.

---

## 4. Fundamentos de Pentest e Leitura de Cenários

Para situar as técnicas do módulo dentro de um ciclo profissional de avaliação:

* **Visibilidade do teste:**
  * *Black box:* simula desconhecimento externo; testa detecção e exposição real, mas pode deixar falhas internas ocultas.
  * *White box:* máxima transparência (arquitetura, código, configurações); favorece cobertura profunda, mas difere da cegueira de um atacante inicial.
  * *Gray box:* meio-termo pragmático (ex.: credencial comum ou diagrama parcial), muito usado para avaliar impacto interno realista.
  * *Observação terminológica:* *Red box* não é classificação padrão de pentest; em operações, o paralelo mais próximo é o escopo de *Red Team*.
* **Pós-exploração:** etapa posterior ao acesso inicial, focada em escalonamento de privilégios, persistência, coleta e movimentação lateral — o momento em que se mede o impacto de negócio.
* **Enumeração vs. origem:** dados enumerados descrevem o **alvo** (tabelas de roteamento, aplicações, usuários e grupos); a **rede de origem** pertence ao ponto de partida do avaliador/atacante.

---

## 5. Ponte com Governança, Segurança e Telemetria na AWS

Embora o laboratório do módulo trabalhe com VMs locais, os princípios de identidade, prevenção e auditoria se traduzem diretamente para a nuvem:

### Identidade e redução de superfície
* **IAM Groups:** organização escalável de permissões para grupos de usuários.
* **Risco de chaves estáticas:** chaves de acesso de longa duração ampliam a janela de exposição caso vazem.
* **IAM Roles:** credenciais temporárias para cargas de trabalho (como EC2), reduzindo segredos fixos.
* **IAM Identity Center:** governança centralizada de acesso e SSO multi-conta.
* **AWS Secrets Manager:** armazenamento e rotação automatizada de segredos.

### Proteção de borda, cargas e postura
* **TLS + ACM:** proteção de dados em trânsito (ex.: até o Application Load Balancer) com gestão de certificados.
* **AWS KMS e CloudHSM:** bases de criptografia e controle de chaves (gerenciado vs. hardware dedicado).
* **AWS WAF:** filtragem de camada de aplicação (HTTP/HTTPS, como SQLi e XSS).
* **AWS Shield (Standard e Advanced):** defesa contra DDoS, com o plano avançado agregando visibilidade ampliada, suporte dedicado e proteção financeira contra picos ligados a ataques.
* **Amazon Inspector:** varredura contínua de vulnerabilidades em EC2, contêineres e Lambda.
* **Amazon GuardDuty:** detecção inteligente de ameaças e anomalias a partir de telemetria.
* **AWS Security Hub:** agregação multi-conta de achados e avaliação de conformidade contra padrões.

### Auditoria, histórico e observabilidade
* **AWS CloudTrail:** trilha contínua de chamadas de API (quem, o quê, quando, onde).
* **AWS Config:** histórico de estado e conformidade de configuração dos recursos.
* **AWS Artifact:** relatórios e certificações de conformidade sob demanda.
* **Amazon CloudWatch:** métricas, logs, alarmes e observabilidade operacional.

---

## 6. Investigação de Alertas, Hipóteses e Contenção

A conexão mais madura entre ofensiva e defensiva está na **qualidade da resposta**:

1. **Alerta não é veredito:** achados de detecção indicam comportamento suspeito ou fora do padrão; exigem confirmação em fontes independentes.
2. **Separação estrita entre fato e hipótese:** registrar o que está comprovado em logs/configurações e rotular explicitamente suposições, evitando conclusões precipitadas de falso positivo ou de comprometimento.
3. **Mapeamento de lacunas:** identificar explicitamente o que falta saber (janela de mudança, IP/região, ação exata, sucesso de autenticação) antes de fechar o diagnóstico.
4. **Contenção proporcional:** distinguir ações reversíveis (ex.: isolar temporariamente, validar com o responsável, desativar chave sob critério) de ações irreversíveis ou disruptivas (ex.: encerrar instâncias ou excluir credenciais sem inventário), avaliando sempre o impacto operacional.

---

## 7. Matriz Comparativa para Revisão Rápida

| Eixo | Pergunta-Chave | Controle / Conceito Central |
| :--- | :--- | :--- |
| **Autenticação** | Como reduzir abuso de senhas e reutilização? | MFA, políticas fortes, rotação, IAM Roles/Identity Center |
| **Rede & Borda** | Como limitar exposição e tráfego malicioso? | Segmentação, TLS/ACM, Security Groups/NACLs, WAF, Shield |
| **Vulnerabilidade** | Há falhas conhecidas nos ativos? | Gestão de patches, hardening, Amazon Inspector |
| **Detecção** | Como perceber tentativas e anomalias? | GuardDuty, logs de auth/SMB/HTTP, correlação temporal |
| **Auditoria** | Como provar o que aconteceu e quando? | CloudTrail, AWS Config, Artifact, CloudWatch |
| **Resposta** | Como agir sem quebrar o negócio? | Hipóteses verificáveis, contenção reversível vs. irreversível |

---
