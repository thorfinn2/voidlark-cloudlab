# Politique de sécurité

Projet : laboratoire local LocalStack + Terraform (pseudonyme Void Lark). Aucun compte AWS réel, aucune donnée personnelle ; les clés du provider valent `test` / `test`.

## Signaler une vulnérabilité

1. Avis de sécurité privé GitHub : onglet « Security » → « Report a vulnerability » (à activer dans les réglages du dépôt par le propriétaire ; GitHub ne propose ce formulaire que pour un dépôt public).
2. À défaut, ou tant que le dépôt est privé : <https://voidlark.me/.well-known/security.txt> (contact par le profil GitHub, sans donnée sensible).

Aucune adresse électronique n'est publiée. N'envoyez pas de donnée personnelle et ne publiez pas de preuve de concept fonctionnelle dans une issue publique.

Les réponses se font au mieux, sans délai garanti.

## Périmètre

- Dans le périmètre : `compose.yaml`, les modules Terraform, la fonction Lambda de remédiation, les workflows GitHub Actions.
- Hors périmètre : LocalStack lui-même (signaler à l'éditeur), les services tiers, les tests intrusifs, le déni de service.

## Hypothèses de sécurité

- LocalStack n'est joignable que depuis `127.0.0.1`. Un signalement qui suppose son exposition sur un réseau est un mésusage connu, sauf si le dépôt le publie à nouveau.
- Le montage de `/var/run/docker.sock` est un risque accepté pour un lab local (voir le README).
- Les politiques IAM sont élargies pour le lab ; ne pas les reprendre sur un vrai compte AWS.

## Versions prises en charge

La branche `main`.

---
English summary: report through GitHub private advisories or security.txt. No email is published. LocalStack must only be reachable on loopback; mounting the Docker socket is a documented lab-only risk.
