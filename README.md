# voidlark-cloudlab

Un réseau AWS **sécurisé par défaut**, décrit en Terraform, exécuté sur [LocalStack](https://localstack.cloud/) sans compte AWS, vérifié par Checkov, avec une Lambda qui **referme** un SSH ouvert à Internet ou un bucket public.

[![CI](https://github.com/thorfinn2/voidlark-cloudlab/actions/workflows/ci.yml/badge.svg)](https://github.com/thorfinn2/voidlark-cloudlab/actions/workflows/ci.yml)
[![Licence MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/thorfinn2/voidlark-cloudlab)

*A least-privilege AWS lab in Terraform, applied on LocalStack, checked with Checkov, and closed back by a remediation Lambda. LocalStack answers APIs; it does not filter packets.*

## À quoi ça sert

Ce projet montre comment construire un réseau cloud sécurisé **en code**, puis le vérifier avant de le déployer. Il tourne en local, sans compte AWS, grâce à LocalStack (un émulateur d'AWS).

Exemple : quelqu'un ouvre par erreur le port SSH (22) à tout Internet. Une fonction Lambda détecte cette règle et la referme automatiquement. Elle fait de même si un espace de stockage (bucket S3) est rendu public par accident. En amont, l'outil Checkov examine le code Terraform et bloquerait cette modification **avant** le déploiement.

Aucun compte AWS n'est nécessaire pour le parcours Community : la facture reste à zéro. L'émulateur répond aux API ; il ne remplace pas un réseau.

Auteur : **Void Lark**.

Le lab s'adresse à quelqu'un qui apprend le réseau et la sécurité cloud : le plan d'adressage, l'ordre des règles NACL, la différence entre une route et un filtre, et une remédiation qui ne sait que fermer.

## Ce qui est construit

- Un VPC `10.42.0.0/16` avec deux sous-réseaux publics et deux sous-réseaux privés, sur deux zones de disponibilité.
- Une passerelle Internet réservée aux sous-réseaux publics. Les sous-réseaux privés n'ont **pas** de route `0.0.0.0/0`.
- Un gateway endpoint S3 sur la table de routage privée.
- Des NACL qui refusent explicitement le SSH depuis Internet, et des security groups sans `0.0.0.0/0` sur le port 22.
- Le security group par défaut du VPC est vidé. La NACL par défaut est adoptée, sans règle, et sans sous-réseau.
- Des VPC flow logs (trafic accepté et refusé) vers un bucket S3.
- Trois buckets (données, flow logs, access logs) : chiffrement SSE-KMS, versionnage, blocage de l'accès public, propriété `BucketOwnerEnforced`, journalisation, cycle de vie, et une politique qui refuse `aws:SecureTransport = false`.
- Une CMK avec rotation, et un rôle IAM de remédiation qui ne peut pas lire les objets.
- Une fonction Lambda Python, déclenchée par EventBridge, qui referme un bucket public ou une règle SSH ouverte sur Internet.
- CloudTrail, **seulement** si `enable_cloudtrail = true`. L'image Community ne sait pas le créer.

Aucune instance n'est lancée. Deux ENI portent les security groups pour qu'ils soient réellement attachés. LocalStack ne leur enverra aucun paquet.

## Architecture

```mermaid
flowchart TB
  admin["CIDR d'administration"]
  igw["Internet Gateway"]

  subgraph vpc ["VPC 10.42.0.0/16"]
    direction TB
    subgraph pub ["Sous-réseaux publics"]
      pubA["public-a / public-b"]
      naclPub["NACL : SSH admin, puis refus SSH Internet, puis 443"]
    end
    subgraph priv ["Sous-réseaux privés"]
      privA["private-a / private-b"]
      naclPriv["NACL : SSH du VPC, refus SSH Internet"]
    end
    vpce["Gateway endpoint S3"]
  end

  kms["CMK KMS"]
  app["Bucket données"]
  logs["Bucket access logs"]
  flowb["Bucket flow logs"]
  flow["VPC flow logs"]
  eb["EventBridge : API + schedule 15 min"]
  fn["Lambda de remédiation"]
  ct["CloudTrail, licence éducative ou Ultimate"]

  admin --> igw --> pub
  priv --> vpce --> app
  flow --> flowb
  app --> logs
  flowb --> logs
  kms --> app
  kms --> flowb
  kms --> logs
  eb --> fn
  fn --> app
  fn --> pub
  ct -.-> flowb
```

Le trait pointillé est le trail : il n'existe pas tant que la variable n'est pas activée, et l'image Community le refuse.

## Plan d'adressage et filtres

| Réseau | CIDR par défaut | Route par défaut | Rôle |
| --- | --- | --- | --- |
| VPC | `10.42.0.0/16` | — | DNS activé |
| public-a / public-b | `10.42.1.0/24`, `10.42.2.0/24` | `0.0.0.0/0` vers l'IGW | Emplacement d'un futur bastion |
| private-a / private-b | `10.42.11.0/24`, `10.42.12.0/24` | aucune | Charges internes, S3 via l'endpoint |

`map_public_ip_on_launch` est faux partout. « Public » veut dire « la table de routage connaît l'IGW », pas « chaque interface reçoit une IP publique ».

Les NACL sont sans état. Une règle large sur les ports éphémères (`1024-65535`) laisserait passer les ports 22 et 3389 si elle était évaluée avant les refus. Les refus SSH et RDP depuis Internet sont donc **numérotés plus bas** que l'autorisation des ports éphémères. L'autorisation SSH depuis `admin_cidr` (par défaut le CIDR du VPC) est encore plus basse, donc elle gagne pour cette source seulement.

`admin_cidr = 0.0.0.0/0` est rejeté par une validation Terraform.

Côté sous-réseaux privés, la NACL autorise quand même TCP/443 et les ports éphémères vers `0.0.0.0/0`. Ce n'est pas un accès Internet : un gateway endpoint S3 vise les plages publiques d'Amazon, et une NACL ne peut pas citer un prefix list. C'est la **table de routage** qui n'a pas de route par défaut. Le security group applicatif, lui, ne sort en 443 que vers le CIDR du VPC et vers le prefix list S3.

## Buckets

Le module `terraform/modules/secure_bucket` impose, pour chaque bucket :

- SSE-KMS avec la CMK du lab et les bucket keys ;
- le versionnage ;
- les quatre drapeaux de Block Public Access ;
- `BucketOwnerEnforced`, donc plus d'ACL ;
- un cycle de vie (versions non courantes à 90 jours, uploads multipart abandonnés à 7 jours) ;
- la journalisation d'accès ;
- un `Deny` sur `aws:SecureTransport = false`.

Le bucket d'access logs se journalise lui-même (préfixe `self/`) pour ne pas créer un quatrième seau. Les buckets de données et de flow logs envoient leurs access logs vers lui.

`force_destroy` est vrai. C'est assumé pour un lab que l'on détruit. Sur un compte réel, ce serait un mauvais défaut.

## Remédiation

`lambda/remediation/handler.py` ne fait que resserrer.

**Bucket.** Il rétablit le Block Public Access, retire les `Allow` dont le principal est public (`*` ou `AWS:*`) sauf s'il existe une condition réellement restrictive (`aws:SourceVpce`, `aws:SourceAccount`, `aws:PrincipalOrgID`, `aws:PrincipalArn`, `aws:PrincipalAccount`, `aws:Userid`). Un `Allow` public « seulement en HTTPS » est quand même retiré : le bucket resterait public. Les principaux de service et les `Deny` sont conservés. Un `Deny` TLS est ajouté s'il manque. Une ACL `AllUsers` ou `AuthenticatedUsers` est neutralisée en passant le bucket en `BucketOwnerEnforced`.

**Security group.** Une règle est dans le périmètre si elle autorise TCP/22, ou un intervalle qui contient 22, ou le protocole `-1`, depuis ou vers `0.0.0.0/0` ou `::/0`. Seul ce CIDR public est révoqué : un `10.42.0.0/16` posé à côté reste. Une règle 443 distincte n'est pas touchée. Conséquence documentée : l'egress par défaut d'un security group neuf (tout protocole vers `0.0.0.0/0`) inclut SSH, donc il est fermé.

Le rôle IAM peut lister les buckets et réécrire leur configuration, décrire les security groups et révoquer des règles. Il a un `Deny` explicite sur `s3:GetObject`, `PutObject` et `DeleteObject`. Il n'a pas `iam:*` ni `s3:*`.

EventBridge a deux règles :

1. un motif sur les appels d'API CloudTrail S3/EC2 et sur un événement de démo `voidlark.lab` ;
2. un `rate(15 minutes)` qui rebalaye le compte.

Sur l'image Community, CloudTrail n'émet rien. Le test d'intégration invoque donc la fonction avec `{"scan": true}`, le même traitement que le schedule. Les fichiers `lambda/events/` montrent les autres formes.

## Démarrage

Prérequis : Docker, Terraform `1.17.2`, Python 3.12, AWS CLI v2, puis :

```bash
python3 -m pip install -r requirements-dev.txt
```

`tflocal` et `awslocal` viennent de ce fichier. `awslocal` affiche un avis de dépréciation au profit de `lstk` ; `DISABLE_DEPRECATION_NOTICE=1` coupe le bandeau (le Makefile le définit). `tflocal` est épinglé en `0.25` : les versions `0.26` et `0.27` importent `hcl2.SerializationOptions`, que `python-hcl2` 8.2 — dépendance de Checkov — n'exporte pas. `0.25` parle encore à Terraform et à l'image Community épinglée.

```bash
make up          # LocalStack
make apply       # tflocal init / validate / apply
make test-unit
make test-integration
make down
```

Les clés du provider sont `test` / `test`. Ce ne sont pas des secrets : avec ces valeurs, un `terraform apply` sans `tflocal` ne peut pas ouvrir un compte AWS. L'apply supporté est `tflocal`, qui écrit `localstack_providers_override.tf` (fichier ignoré par git) et pointe les endpoints vers `http://localhost:4566`.

`awslocal s3 ls` doit montrer les trois buckets `voidlark-*-000000000000`.

Pour rejouer l'incident à la main :

```bash
awslocal s3 mb s3://voidlark-victim --region eu-west-3
awslocal s3api put-public-access-block --bucket voidlark-victim \
  --public-access-block-configuration BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false
awslocal lambda invoke --function-name voidlark-remediate \
  --payload file://lambda/events/scan.json /tmp/remediation.json
```

### GitHub Codespaces

Le dossier `.devcontainer` installe Terraform, Python, l'AWS CLI, Docker-outside-of-Docker, puis `tflocal`, `awslocal`, pytest, moto et Checkov. Au premier démarrage :

```bash
make up && make apply && make test-unit && make test-integration
```

Un secret Codespaces nommé `LOCALSTACK_AUTH_TOKEN` est exposé au conteneur s'il existe. Le fichier devcontainer ne contient pas le jeton.

### Licence éducative et CloudTrail

CloudTrail est inclus dans les licences éducative et Ultimate de LocalStack, pas dans l'image Community.

Sans jeton, `scripts/localstack.sh` tire `localstack/localstack:4.14.0`. C'est le dernier tag Community qui démarre sans authentification (février 2026). Il ne reçoit plus de correctifs. Avec `LOCALSTACK_AUTH_TOKEN`, le script passe sur `localstack/localstack-pro:latest`, sauf si `LOCALSTACK_IMAGE` est déjà défini.

CloudTrail se crée à part, pour ne pas faire échouer la CI Community :

```bash
export LOCALSTACK_AUTH_TOKEN=...   # secret, jamais commité
export TF_VAR_enable_cloudtrail=true
make down && make up && make apply
```

Le script ajoute alors le service `cloudtrail` à `SERVICES`. Sur Community, `CreateTrail` répond que l'API n'est pas dans la licence : c'est le comportement vérifié, pas un oubli.

## Tests et CI

| Commande | Rôle |
| --- | --- |
| `pytest -m "not integration"` | moto : politique, ACL, SSH v4/v6, plage de ports, événement CloudTrail |
| `terraform fmt`, `tflint`, `checkov` | forme, règles AWS, contrôles |
| `tflocal apply` puis `plan -detailed-exitcode` | l'apply est rejouable, diff vide |
| `pytest -m integration` | la Lambda déployée referme un bucket et un security group créés pour l'occasion |
| second `plan` | la remédiation n'a pas réécrit les ressources gérées par Terraform |

Le workflow `.github/workflows/ci.yml` enchaîne ces étapes. `LOCALSTACK_AUTH_TOKEN` est un secret **optionnel** : absent, l'image Community est utilisée et `enable_cloudtrail` reste faux. Le workflow ne fait pas échouer la Community pour obtenir CloudTrail.

Checkov ignore deux contrôles, avec la raison dans le code : la Lambda hors VPC (`CKV_AWS_117`) et la signature de code (`CKV_AWS_272`). La réplication cross-region (`CKV_AWS_144`) et les notifications S3 (`CKV2_AWS_62`) sont aussi ignorées dans le module bucket : la première n'est pas émulée, les secondes ne voient pas un `PutBucketPolicy`.

## Ce que LocalStack émule, et ce qu'il n'émule pas

Vérifié sur `localstack/localstack:4.14.0` sans jeton.

| Appel | Community 4.14 |
| --- | --- |
| VPC, sous-réseaux, routes, IGW, endpoint S3, NACL, security groups, ENI | l'API stocke l'objet |
| Flow log vers S3 | `CreateFlowLogs` réussit |
| S3 : chiffrement KMS, versionnage, Block Public Access, ownership, politique | stockés, relisibles |
| KMS : clé et rotation | la clé existe, la rotation est enregistrée |
| IAM, EventBridge, SQS, Lambda, journaux | l'API et l'exécution Lambda passent |
| CloudTrail | erreur de licence |

Ce que l'émulateur **ne fait pas**, et qu'il ne faut pas présenter comme fait :

- **Aucun routage.** Un paquet ne traverse pas le VPC. Les security groups et les NACL ne filtrent rien : ils sont seulement enregistrés. Un `ping` entre deux ENI ne prouve rien, parce qu'il n'y a pas de data plane.
- **Les flow logs ne capturent pas de trafic.** La ressource existe. Les fichiers `AWSLogs/` ne sont pas produits comme sur AWS, faute de paquets et de service de livraison réel.
- **`aws:SecureTransport` n'est pas évalué** par défaut. Le lab parle HTTP à l'edge `:4566`. La politique de refus TLS est bien posée ; un `GET` derrière elle réussit quand même. `ENFORCE_IAM=1` rapprocherait le comportement d'AWS et casserait le lab, qui n'a pas de TLS sur l'edge. Sur un vrai compte, le même `Deny` bloquerait le HTTP.
- **IAM n'est pas un vrai PDP** tant que l'enforcement n'est pas activé. Le rôle least-privilege est le document que l'on relit. LocalStack ne refuse pas un appel hors politique.
- **KMS n'est pas un HSM.** La rotation est un drapeau, pas une cérémonie de rewrap des données.
- **Les zones de disponibilité sont des noms.** `eu-west-3a` et `eu-west-3b` ne sont pas deux salles.
- **Lambda et le VPC.** La fonction n'est pas placée dans le VPC. L'attachement ENI des Lambda est incomplet ici, et sur AWS il exigerait un chemin vers les API (endpoint ou NAT) que ce lab refuse aux sous-réseaux privés. Le code est celui que l'on déploierait : `boto3` sans endpoint en dur. LocalStack injecte `AWS_ENDPOINT_URL` (l'IP du conteneur, sur le réseau Compose) dans l'exécution ; le handler passe en path-style uniquement dans ce cas. `HOSTNAME_FROM_LAMBDA` n'est pas fixé à un nom : LocalStack le recopierait dans le DNS du conteneur, et Docker 29 refuse un nom d'hôte à cet endroit. Si une vieille table `iptables-legacy` laisse `FORWARD` à `DROP`, les conteneurs ne se voient plus alors que le port publié répond encore : `scripts/localstack.sh` remet cette politique à `ACCEPT` quand il le peut.
- **`kms_key_arn` sur la fonction n'est pas relu.** LocalStack 4.14 accepte la valeur puis l'omet au refresh. Le code pose quand même la CMK (c'est le bon réglage sur AWS) et ignore ce seul attribut au plan, sinon chaque `plan` serait sale. Le groupe de logs et la file DLQ, eux, gardent la CMK.
- **EventBridge ne rejoue pas CloudTrail** sur Community, puisque le service est absent. La livraison asynchrone des événements, quand elle existe, reste moins fidèle qu'un `lambda invoke`.
- **Pas de NAT, pas de Network Firewall, pas d'organisations, pas de SCP, pas de facture, pas de quota réel.**

La valeur du lab est la revue du code et le test de la remédiation, pas une preuve que le filtre réseau tient sous trafic.

## Arborescence

```
.devcontainer/          Codespaces : Terraform, AWS CLI, Docker, tflocal, awslocal
.github/workflows/ci.yml
compose.yaml            LocalStack
lambda/remediation/     fonction Python
lambda/events/          exemples d'événements
lambda/tests/           unitaires moto + intégration LocalStack
terraform/              module racine
terraform/modules/secure_bucket/
scripts/localstack.sh
```

## Sécurité du lab

- LocalStack n'écoute que sur `127.0.0.1:4566` par défaut (`LOCALSTACK_BIND`). Son API n'a pas d'authentification. Ne publiez jamais ce port sur une interface réseau : Docker contourne `ufw`.
- Le conteneur monte `/var/run/docker.sock`, nécessaire aux fonctions Lambda. Ce montage donne le contrôle de l'hôte à tout ce qui atteint LocalStack. Un proxy de socket ne constitue pas une frontière sûre ici (LocalStack doit créer des conteneurs). Pour un risque jugé inacceptable, lancez le lab dans une machine virtuelle dédiée ou dans Codespaces.
- Codespaces : `.devcontainer` fixe `LOCALSTACK_BIND=0.0.0.0`. La machine n'est pas sur un réseau local et le port reste privé par défaut ; ne le passez pas en public.
- Les politiques IAM de `terraform/iam.tf` (fonction de remédiation) sont larges pour le lab. Ne les copiez pas telles quelles sur un vrai compte AWS : restreindre les ressources (préfixe de bucket, balises) avant tout usage réel.
- Signalement : voir [SECURITY.md](SECURITY.md).

## Limites

Le MVP ne lance pas de bastion, pas de NAT et pas d'interface endpoint autre que le gateway S3. Le schedule de 15 minutes est un filet, pas un contrôle temps réel. La fonction referme l'exposition qu'elle sait reconnaître ; elle ne détecte pas une politique rendue publique par un principal du type `arn:aws:iam::*:root` déguisé autrement que par `*`, ni un port 22 publié via un prefix list. Ces cas sont hors du périmètre annoncé.

## Licence

MIT. Copyright 2026 Void Lark. Voir [LICENSE](LICENSE).
