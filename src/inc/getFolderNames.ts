import { promises as fs } from 'fs';
import path from 'path';

// only folders, no files   
export async function getFolderNames(
    dirPath: string,
    recursively = true
): Promise<string[]> {
    const entries = await fs.readdir(dirPath, { withFileTypes: true });
    const directoriesFound: string[] = [];

    for (const entry of entries) {
        if (entry.isDirectory()) {
            const fullPath = path.join(dirPath, entry.name);
            directoriesFound.push(fullPath);

            if (recursively) {
                const subDirectories = await getFolderNames(fullPath, recursively);
                directoriesFound.push(...subDirectories);
            }
        }
    }

    return directoriesFound;
}