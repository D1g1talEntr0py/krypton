import { registerHooks } from 'node:module';

// typescript-eslint has no TS 7.1 API support yet (typescript-eslint/typescript-eslint#10940), and pnpm cannot override peer
// dependencies, so `typescript` (and subpaths like `typescript/lib/tsserverlibrary`) is redirected to the TS 6 API for typescript-eslint and its helpers only.
const typeScriptSpecifier = /^typescript(?=\/|$)/;
const typeScriptEslintModule = /\/node_modules\/\.pnpm\/(?:typescript-eslint|@typescript-eslint\+|ts-api-utils)[^/]*\//;

registerHooks({
	/**
	 * Resolves `typescript` and its subpaths to the TS 6 API for typescript-eslint and its helpers.
	 * @param specifier The module specifier being resolved.
	 * @param context The context of the module resolution.
	 * @param nextResolve The next resolver in the chain.
	 * @returns The resolved module information or the result of the next resolver.
	 */
	resolve(specifier, context, nextResolve) {
		return typeScriptSpecifier.test(specifier) && context.parentURL !== undefined && typeScriptEslintModule.test(context.parentURL)
			? nextResolve(specifier.replace(typeScriptSpecifier, 'typescript6'), { ...context, parentURL: import.meta.url })
			: nextResolve(specifier, context);
	}
});