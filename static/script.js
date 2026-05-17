// State
let frontendPrivateKey = null;
let frontendPublicKey = null;
let backendPublicKey = null;

// DOM Elements
const btnExchange = document.getElementById('btn-exchange');
const btnSend = document.getElementById('btn-send');
const messageInput = document.getElementById('message-input');
const exchangeStatus = document.getElementById('exchange-status');
const logsContainer = document.getElementById('logs');

// Helper: Add log
function addLog(message, type = 'info') {
    const div = document.createElement('div');
    div.className = `log-entry ${type}`;
    
    const time = new Date().toLocaleTimeString();
    div.innerHTML = `<span class="time">[${time}]</span> <span class="msg">${message}</span>`;
    
    logsContainer.appendChild(div);
    logsContainer.scrollTop = logsContainer.scrollHeight;
}

// Helper: Sleep for artificial delay
const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms));

// 1. Key Exchange
btnExchange.addEventListener('click', async () => {
    try {
        btnExchange.disabled = true;
        exchangeStatus.className = 'status-indicator loading';
        exchangeStatus.textContent = 'Generating RSA Keypair (1024-bit)...';
        addLog('Generating frontend RSA keys...', 'info');

        // Allow UI to update and add artificial delay
        await sleep(1000);
        
        const crypt = new JSEncrypt({default_key_size: 1024});
        crypt.getKey();
        frontendPrivateKey = crypt.getPrivateKey();
        frontendPublicKey = crypt.getPublicKey();
        
        addLog('Frontend keys generated successfully.', 'success');
        addLog(`Frontend Public Key: \n${frontendPublicKey.substring(0, 100)}...`, 'dim');

        await sleep(1000);
        exchangeStatus.textContent = 'Exchanging keys with backend...';
        addLog('Sending frontend public key to backend...', 'info');
        
        await sleep(1000);

        const response = await fetch('/api/exchange', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ public_key: frontendPublicKey })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || 'Server error during key exchange');
        }

        backendPublicKey = data.public_key;
        
        addLog('Backend keys generated and received successfully.', 'success');
        addLog(`Backend Public Key: \n${backendPublicKey.substring(0, 100)}...`, 'dim');
        
        await sleep(1000);
        exchangeStatus.className = 'status-indicator success';
        exchangeStatus.textContent = 'Key Exchange Successful! Connection secured.';

        // Enable send section
        messageInput.disabled = false;
        btnSend.disabled = false;
        btnExchange.textContent = 'Re-initiate Key Exchange';
        btnExchange.disabled = false;
        
    } catch (err) {
        console.error(err);
        exchangeStatus.className = 'status-indicator error';
        exchangeStatus.textContent = `Key Exchange Failed: ${err.message}`;
        addLog(`Key Exchange Failed: ${err.message}`, 'error');
        btnExchange.disabled = false;
    }
});

// 2. Send Message
btnSend.addEventListener('click', async () => {
    const rawMessage = messageInput.value.trim();
    if (!rawMessage) {
        addLog('Please enter a message to send.', 'warning');
        return;
    }

    try {
        btnSend.disabled = true;
        const originalText = btnSend.textContent;
        btnSend.textContent = 'Processing...';
        
        addLog(`Preparing to send message: "${rawMessage}"`, 'info');
        await sleep(1000);

        // Encrypt with backend public key
        const encryptor = new JSEncrypt();
        encryptor.setPublicKey(backendPublicKey);
        const encryptedMessage = encryptor.encrypt(rawMessage);

        if (!encryptedMessage) {
            throw new Error('Encryption failed. Message might be too long for the RSA key size.');
        }

        addLog(`Message encrypted. Payload (Base64): ${encryptedMessage.substring(0, 60)}...`, 'dim');
        await sleep(1000);
        addLog('Transmitting encrypted data to backend...', 'info');
        await sleep(1500); // simulate network transit

        const response = await fetch('/api/send', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ encrypted_message: encryptedMessage })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || 'Server error during data transfer');
        }

        addLog(`Received encrypted status from backend: ${data.encrypted_status.substring(0, 60)}...`, 'dim');
        await sleep(1000);
        addLog('Decrypting backend response...', 'info');
        await sleep(1000);

        // Decrypt with frontend private key
        const decryptor = new JSEncrypt();
        decryptor.setPrivateKey(frontendPrivateKey);
        const decryptedStatus = decryptor.decrypt(data.encrypted_status);

        if (decryptedStatus === null || decryptedStatus === false) {
            throw new Error('Decryption of backend status failed.');
        }

        addLog(`Backend Status Decrypted: "${decryptedStatus}"`, 'success');
        
        // Clear input on success
        messageInput.value = '';
        btnSend.textContent = originalText;

    } catch (err) {
        console.error(err);
        addLog(`Data Transfer Failed: ${err.message}`, 'error');
        btnSend.textContent = 'Encrypt & Send Data';
    } finally {
        btnSend.disabled = false;
    }
});
