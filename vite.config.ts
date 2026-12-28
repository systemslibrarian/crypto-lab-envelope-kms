import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-envelope-kms/',
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({
      directory: 'python',
      fileName: 'envelope-kms-python-kit.zip',
      prefix: 'envelope-kms-python-kit',
    }),
  ],
});
