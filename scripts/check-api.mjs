// Checks that the public declaration of a built file only gains lines.
//
// The declaration file that the compiler writes is the contract of the public
// API. Each line of the reference (comments and blank lines left out) must
// still be in the new declaration, in the same order. A new line is accepted:
// an addition does not break a user. A line that is gone or that has changed
// is refused: a member was removed, renamed, or its type was changed.
//
//   node scripts/check-api.mjs            check (run "npm run build" first)
//   node scripts/check-api.mjs --update   write the references again, on purpose
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");

/** the built declaration files whose public API is kept, and their references */
const checked = [
    {
        built: "packages/node-opcua-pki/dist/lib/pki/certificate_manager.d.ts",
        reference: "test/fixtures/api/certificate_manager.d.ts.txt"
    },
    {
        built: "packages/node-opcua-pki/dist/lib/pki/certificate_slot_types.d.ts",
        reference: "test/fixtures/api/certificate_slot_types.d.ts.txt"
    },
    {
        built: "packages/node-opcua-pki/dist/lib/pki/certificate_types.d.ts",
        reference: "test/fixtures/api/certificate_types.d.ts.txt"
    }
];

/**
 * The lines that declare something: no comment, no blank line, no trailing
 * space, and no import statement. An import is not a member of the API, and
 * the compiler can write the same import in more than one form.
 */
export function significantLines(declaration) {
    return declaration
        .replace(/\r\n/g, "\n")
        .replace(/\/\*[\s\S]*?\*\//g, "")
        .replace(/^import\b[\s\S]*?;[ \t]*$/gm, "")
        .split("\n")
        .map((line) => line.replace(/\/\/.*$/, "").trimEnd())
        .filter((line) => line.trim().length > 0);
}

/** the lines of `reference` that are not in `current`, when both are read in order */
export function missingLines(reference, current) {
    const missing = [];
    let position = 0;
    for (const line of reference) {
        const found = current.indexOf(line, position);
        if (found === -1) {
            missing.push(line);
        } else {
            position = found + 1;
        }
    }
    return missing;
}

function main() {
    const update = process.argv.includes("--update");
    let failed = false;
    for (const { built, reference } of checked) {
        const builtFile = path.join(root, built);
        const referenceFile = path.join(root, reference);
        if (!fs.existsSync(builtFile)) {
            console.error(`check-api: ${built} is not there: run "npm run build" first`);
            failed = true;
            continue;
        }
        const current = significantLines(fs.readFileSync(builtFile, "utf-8"));
        if (update) {
            fs.mkdirSync(path.dirname(referenceFile), { recursive: true });
            fs.writeFileSync(referenceFile, `${current.join("\n")}\n`);
            console.log(`check-api: wrote ${reference} (${current.length} lines)`);
            continue;
        }
        if (!fs.existsSync(referenceFile)) {
            console.error(`check-api: ${reference} is not there: run "node scripts/check-api.mjs --update" one time`);
            failed = true;
            continue;
        }
        const wanted = significantLines(fs.readFileSync(referenceFile, "utf-8"));
        const missing = missingLines(wanted, current);
        if (missing.length > 0) {
            failed = true;
            console.error(`check-api: ${built} lost ${missing.length} line(s) of its public declaration:`);
            for (const line of missing) {
                console.error(`  - ${line.trim()}`);
            }
            console.error(
                'A removed or changed member breaks a user. If the change is wanted, run "node scripts/check-api.mjs --update".'
            );
        } else {
            console.log(`check-api: ${built}: ${wanted.length} lines kept, ${current.length - wanted.length} added`);
        }
    }
    process.exit(failed ? 1 : 0);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    main();
}
