import eventlet
eventlet.monkey_patch()

from flask import Flask, request
from flask_socketio import SocketIO, emit

app = Flask(__name__)
socketio = SocketIO(app, cors_allowed_origins="*")

@app.route('/')
def index():
    return "Dashboard is running."

@app.route('/alert', methods=['POST'])
def alert():
    data = request.json
    print(f"Alert received: {data}")
    socketio.emit('alert', data)
    return "OK", 200

if __name__ == '__main__':
    socketio.run(app, host='0.0.0.0', port=5002)