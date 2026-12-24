import fs from 'fs';
import path from 'path';

let cachedRootDir: string | null = null

export function findUpSync(filename: string, startDir = __dirname): string | null {
  let currentDir = startDir;

  while (true) {
    const fullPath = path.join(currentDir, filename);
    // console.log(`Checking ${fullPath}`);
    if (fs.existsSync(fullPath)) return fullPath;

    const parentDir = path.dirname(currentDir);
    if (parentDir === currentDir) return null;
    currentDir = parentDir;
  }
}

export function rootDir(append: string[] = []): string {
    if (cachedRootDir) return path.join(cachedRootDir, ...append);
    const root = findUpSync('package.json',__dirname);
    if (!root) throw new Error('rootDir could not be determine');
    cachedRootDir = path.dirname(root);
    return path.join(cachedRootDir, ...append);
}
