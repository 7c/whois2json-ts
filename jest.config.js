const { pathsToModuleNameMapper } = require('ts-jest')
const { compilerOptions } = require('./tsconfig')

/** @type {import('ts-jest').JestConfigWithTsJest} */
module.exports = {
      preset: 'ts-jest',
      testEnvironment: 'node',
      verbose: true,
      // silent: true,
      randomize: true,
      testTimeout: 15000,
      // collectCoverage: true,
      // debug:true,
      maxWorkers: 10,
      testMatch: ["**/?(*.)+(jest|test).ts"],
      moduleNameMapper: pathsToModuleNameMapper(compilerOptions.paths || {}, { prefix: '<rootDir>/' }),
      modulePaths: ['<rootDir>'],
      modulePathIgnorePatterns: ["<rootDir>/training","<rootDir>/node_modules","<rootDir>/dist","<rootDir>/cacheFolder"]
      // setupFilesAfterEnv: ["<rootDir>/jest/jestsetup.js"],
}