# Como recompilar `contracts/AuditAnchor.sol`

Este ambiente não tem o binário nativo `solc` disponível (acesso de rede a
`binaries.soliditylang.org`, de onde o `py-solc-x` normalmente o
descarrega, está bloqueado neste sandbox). Em alternativa, usa-se o build
JS/WASM do `solc` via Node — funciona de forma idêntica para compilação,
só corre mais devagar.

```bash
mkdir -p solc-compile && cd solc-compile
npm install solc@0.8.19
```

Cria `compile.js`:
```javascript
const solc = require("solc");
const fs = require("fs");
const path = require("path");

const contractPath = path.resolve(__dirname, "..", "contracts", "AuditAnchor.sol");
const source = fs.readFileSync(contractPath, "utf8");

const input = {
  language: "Solidity",
  sources: { "AuditAnchor.sol": { content: source } },
  settings: {
    outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } },
  },
};

const output = JSON.parse(solc.compile(JSON.stringify(input)));

if (output.errors) {
  const fatal = output.errors.filter((e) => e.severity === "error");
  for (const e of output.errors) console.error(e.formattedMessage);
  if (fatal.length > 0) process.exit(1);
}

const contract = output.contracts["AuditAnchor.sol"]["AuditAnchor"];
fs.writeFileSync(
  path.resolve(__dirname, "..", "contracts", "compiled", "AuditAnchor.json"),
  JSON.stringify({ abi: contract.abi, bytecode: contract.evm.bytecode.object }, null, 2)
);
console.log("Compilado com sucesso -> contracts/compiled/AuditAnchor.json");
```

```bash
node compile.js
```

Num ambiente com acesso de rede normal, `py-solc-x` (`pip install py-solc-x`, depois `solcx.install_solc("0.8.19")`) é o caminho mais simples — só foi preciso este contorno por causa das restrições de rede deste sandbox específico. Documentado aqui para que quem continuar este projeto não perca tempo a descobrir a mesma coisa.
