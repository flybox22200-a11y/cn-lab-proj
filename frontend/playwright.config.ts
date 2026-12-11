import {defineConfig} from "@playwright/test";
export default defineConfig({testDir:"./tests",workers:1,timeout:45000,use:{baseURL:"http://127.0.0.1:3000",channel:"msedge",headless:true},webServer:[
 {command:"npm.cmd run start",url:"http://127.0.0.1:3000",reuseExistingServer:false,timeout:60000},
 {command:"..\\backend\\.venv\\Scripts\\python.exe -m uvicorn app.main:app --app-dir ..\\backend --host 127.0.0.1 --port 8000",url:"http://127.0.0.1:8000/api/v1/health",reuseExistingServer:false,timeout:30000,env:{TRAFFICLENS_DB:"../backend/data/browser-test.db"}}
]});
