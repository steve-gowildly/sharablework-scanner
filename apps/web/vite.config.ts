import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
	plugins: [react()],
	server: {
		port: 5174,
		proxy: {
			'/api': {
				target: process.env.VITE_API_ORIGIN ?? 'http://localhost:4100',
				changeOrigin: true,
			},
		},
	},
	build: {
		outDir: 'dist',
		sourcemap: false,
	},
});
