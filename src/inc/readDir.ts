import { promises as fs } from 'fs';
import path from 'path';
import chalk from 'chalk';

export async function readDir(
    dirPath: string,
    recursively = true
): Promise<string[]> {
    const entries = await fs.readdir(dirPath, { withFileTypes: true });
    const files: string[] = [];

    // console.log(chalk.yellow.inverse(dirPath));

    for (const entry of entries) {
        const fullPath = path.join(dirPath, entry.name);

        if (entry.isDirectory() && recursively) {
            const subFiles = await readDir(fullPath, recursively);
            files.push(...subFiles);
        } else if (entry.isFile()) {
            // console.log(chalk.gray(fullPath));
            files.push(fullPath);
        }
    }

    return files;
}