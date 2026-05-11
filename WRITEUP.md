# 🕵️‍♂️ Write-Up Masterclass : OWASP UnCrackable Level 3 (Android)

## 📌 Contexte et Objectif
L'UnCrackable Level 3 de l'OWASP est un challenge classique de reverse engineering Android. L'objectif est de retrouver un secret (flag) caché au sein de l'application. 
Pour ce write-up, j'ai opté pour une approche **100% statique**. Bien que l'utilisation de Frida (instrumentation dynamique) aurait permis de dumper la mémoire rapidement, l'analyse statique stricte permet de démontrer une compréhension approfondie des appels JNI, de l'assembleur ARM64, et des techniques de dés-obfuscation (O-LLVM).

---

## 🛠️ Phase 1 : Reconnaissance et Analyse Java (Jadx & rg)

La première étape consiste à analyser l'APK (Manifest et code Dalvik/Smali) pour comprendre le flux d'exécution.

### 1.1. L'arborescence et les mécanismes de défense
L'analyse de l'APK via Jadx révèle le package `sg.vantagepoint.uncrackable3`. Les développeurs ont mis en place plusieurs mécanismes de sécurité dans le dossier `util` :
* `RootDetection.java` : Détection de binaires `su`, vérification des test-keys et répertoires root classiques.
* `IntegrityCheck.java` : Vérification du CRC des librairies natives et du `classes.dex`.
* Un thread `AsyncTask` anti-debug : Surveille l'attachement d'un debugger via `Debug.isDebuggerConnected()`.

**Choix stratégique :** Étant donné que je mène une analyse strictement statique (l'application ne sera jamais exécutée), ces protections ne me bloqueront pas. Je peux les ignorer en toute sécurité.

### 1.2. Recherche des "Low Hanging Fruits"
Pour gagner du temps sur l'analyse Java, j'utilise `rg` (ripgrep) sur le code source décompilé afin d'isoler rapidement les variables intéressantes :

```bash
$ rg -i "pizza"
smali\sg\vantagepoint\uncrackable3\MainActivity.smali
11:.field private static final xorkey:Ljava/lang/String; = "pizzapizzapizzapizzapizz"
```

Une clé XOR (`xorkey`) est stockée en clair. L'inspection de `MainActivity.java` montre comment elle est utilisée.

### 1.3. Le Pont JNI (Java Native Interface)
L'application charge une librairie native (`System.loadLibrary("foo")`) et déclare des fonctions JNI :

```java
private native void init(byte[] bArr);
private CodeCheck check; // Contient la méthode native check_code()
```

Dans la méthode `onCreate()`, l'application initialise le code natif en lui passant notre clé :
`init(xorkey.getBytes());`

Le secret est donc enfoui dans `libfoo.so`.

---

## 🔬 Phase 2 : Deep Dive dans le Code Natif (Ghidra)
J'extrais `lib/arm64-v8a/libfoo.so` via apktool et la charge dans Ghidra pour désassembler le code ARM64.

### 2.1. Cartographie des Exports JNI
Les développeurs n'ont pas utilisé d'enregistrement dynamique (`RegisterNatives` dans `JNI_OnLoad`). Les noms des fonctions JNI sont donc exportés en clair. Dans le Symbol Tree de Ghidra, j'isole mes deux cibles :

- `Java_sg_vantagepoint_uncrackable3_MainActivity_init`
- `Java_sg_vantagepoint_uncrackable3_CodeCheck_bar`

### 2.2. Analyse de la logique de validation (`CodeCheck_bar`)
Le pseudo-code C généré par Ghidra pour la vérification du mot de passe est limpide :

```c
// iVar2 contient la longueur de l'input utilisateur (récupéré via GetStringUTFLength)
if (iVar2 == 0x18) { // 0x18 = 24 caractères
  uVar5 = 0;
  do {
    // Boucle de vérification octet par octet
    if (*(byte *)(Input + uVar5) != (*(byte *)((long)&DAT_00115038 + uVar5) ^ local_68[uVar5]) )
        goto echec;
    uVar5 = uVar5 + 1;
  } while (uVar5 < 0x18);
}
```

L'opération clé est un XOR : `Input == DAT_00115038 ^ local_68`.

### 2.3. Où est le flag ?
En analysant la fonction d'initialisation (`init`), je découvre ceci :

```c
__src = GetStringUTFChars(param_1,param_3,0); // param_3 est notre "xorkey"
strncpy((char *)&DAT_00115038,__src,0x18);
```

L'application stocke `"pizzapizzapizzapizzapizz"` dans la variable globale `DAT_00115038`.
Par conséquent, le véritable flag chiffré réside dans `local_68`.

`local_68` est une variable allouée sur la pile et remplie juste avant la boucle par la fonction `FUN_001010e0(local_68);`.

---

## 🛡️ Phase 3 : Affronter l'Obfuscator-LLVM (O-LLVM)
L'ouverture de la fonction génératrice `FUN_001010e0` dévoile un mur de code obfusqué. Les développeurs ont compilé cette librairie avec O-LLVM.

### 3.1. Bogus Control Flow & Code Mort
Le code est saturé d'instructions inutiles visant à casser l'analyse statique (Ghidra peine à simplifier le graphe de contrôle) :

```c
lVar3 = DAT_00115008 * 0x41c64e6d + 0x3039; // PRNG LCG bidon
DAT_00115008 = lVar3;
puVar1 = malloc(0x10); // Allocations inutiles
if (puVar1 != (uint *)0x0) { ... manipulation de pointeurs factices ... }
```

> **Note technique :** La constante `0x41c64e6d` est un indicateur fort d'un *Linear Congruential Generator*, souvent utilisé par les obfuscateurs pour générer du code mathématique aléatoire.

### 3.2. Extraction du Payload
En ignorant ce bruit visuel, l'analyse de la toute fin de la fonction révèle enfin les instructions légitimes. Le pointeur de retour (`param_1`, qui est `local_68`) reçoit des valeurs en dur :

```c
  if (_1_sub_doit__opaque_list1_1 != (uint *)0x0) {
    *param_1 = 0; // Nettoyage de la pile
    // ...
    // Assignation du flag chiffré en 3 blocs de 64 bits
    param_1[1] = 0x15131d5a1903000d; // Offset 8 (octets 8 à 15)
    *param_1 =   0x1549170f1311081d; // Offset 0 (octets 0 à 7)
    param_1[2] = 0x14130817005a0e08; // Offset 16 (octets 16 à 23)
  }
```

---

## 🧩 Phase 4 : Endianness et Déchiffrement

### 4.1. Le piège du Little-Endian
La cible matérielle est une architecture ARM64. L'ARM utilise le format Little-Endian, ce qui signifie que les octets de poids faible sont stockés aux adresses les plus basses.
Si l'on concatène directement les valeurs hexadécimales lues dans Ghidra, le flag sera corrompu. Il est impératif d'inverser chaque bloc de 8 octets.

**Inversion octet par octet :**

* `*param_1` (`0x1549170f1311081d`) ➡️ `1d 08 11 13 0f 17 49 15`
* `param_1[1]` (`0x15131d5a1903000d`) ➡️ `0d 00 03 19 5a 1d 13 15`
* `param_1[2]` (`0x14130817005a0e08`) ➡️ `08 0e 5a 00 17 08 13 14`

**Payload chiffré final :** `1d0811130f1749150d0003195a1d1315080e5a0017081314`

### 4.2. CyberChef : Le XOR final
Pour la dernière étape, je passe le payload brut dans CyberChef :

1. **Input :** `1d0811130f1749150d0003195a1d1315080e5a0017081314`
2. Recette **From Hex**.
3. Recette **XOR** avec la clé UTF-8 trouvée à l'étape 1 : `pizzapizzapizzapizzapizz`.

🎉 **Flag Obtenu :**
`making owasp great again`
