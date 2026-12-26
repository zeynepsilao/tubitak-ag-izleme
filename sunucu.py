import asyncio
import websockets
import subprocess
import json
import os

connected_clients = set()

# Npcap DLL yolunu Python calisirken sisteme otomatik ekle
os.environ["PATH"] += os.pathsep + r"C:\Windows\System32\Npcap"

async def handler(websocket):
    connected_clients.add(websocket)
    print("New web client connected.")
    try:
        await websocket.wait_closed()
    finally:
        connected_clients.remove(websocket)

async def read_c_program_output():
    # Buradaki '5' rakamini kendi Wi-Fi adaptör numaranizla degistirin
    process = subprocess.Popen(
        ['ag_dinleyici.exe', '5'], 
        stdout=subprocess.PIPE, 
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1
    )

    print("C program started on the selected device, listening for packets...")

    while True:
        line = process.stdout.readline()
        if not line:
            break
        
        line = line.strip()
        if line and connected_clients:
            payload = json.dumps({"type": "packet", "data": line})
            websockets.broadcast(connected_clients, payload)
        
        await asyncio.sleep(0.01)

async def main():
    async with websockets.serve(handler, "localhost", 8765):
        print("WebSocket server running on ws://localhost:8765")
        await read_c_program_output()

if __name__ == "__main__":
    asyncio.run(main())