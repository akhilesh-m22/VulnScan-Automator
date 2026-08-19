document.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('scan-form');
    const scanBtn = document.getElementById('scan-btn');
    const btnText = document.querySelector('.btn-text');
    const spinner = document.getElementById('spinner');
    const loadingText = document.getElementById('loading-text');
    
    const resultsSection = document.getElementById('results-section');
    const scanResults = document.getElementById('scan-results');
    const errorMessage = document.getElementById('error-message');
    
    const summaryCards = document.getElementById('summary-cards');
    const hostsContainer = document.getElementById('hosts-container');

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        
        const target = document.getElementById('target').value;
        const ports = document.getElementById('ports').value;
        
        // Reset UI
        resultsSection.classList.add('hidden');
        scanResults.classList.add('hidden');
        errorMessage.classList.add('hidden');
        
        // Loading State
        scanBtn.disabled = true;
        btnText.textContent = 'Scanning...';
        spinner.classList.remove('hidden');
        loadingText.classList.remove('hidden');
        
        try {
            const response = await fetch('/api/scan', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ target, ports })
            });
            
            const data = await response.json();
            
            if (!response.ok || !data.success) {
                throw new Error(data.error || 'Failed to complete scan');
            }
            
            renderResults(data);
            
        } catch (error) {
            errorMessage.textContent = error.message;
            errorMessage.classList.remove('hidden');
            errorMessage.className = 'alert alert-error'; // Reset to error class
            resultsSection.classList.remove('hidden');
        } finally {
            // Restore UI
            scanBtn.disabled = false;
            btnText.textContent = 'Initiate Scan';
            spinner.classList.add('hidden');
            loadingText.classList.add('hidden');
        }
    });

    function renderResults(data) {
        summaryCards.innerHTML = '';
        hostsContainer.innerHTML = '';
        
        if (!data.hosts || data.hosts.length === 0) {
            errorMessage.textContent = "No open TCP ports found on the target.";
            errorMessage.className = 'alert'; // Remove error class for a neutral info message
            errorMessage.style.background = 'rgba(99, 102, 241, 0.1)';
            errorMessage.style.border = '1px solid rgba(99, 102, 241, 0.3)';
            errorMessage.style.color = '#a5b4fc';
            errorMessage.classList.remove('hidden');
            resultsSection.classList.remove('hidden');
            return;
        }

        let totalPorts = 0;
        let critical = 0;
        let high = 0;
        let medium = 0;
        let low = 0;
        
        data.hosts.forEach(host => {
            if(host.ports.length === 0) return;
            totalPorts += host.ports.length;
            
            host.ports.forEach(p => {
                if(p.level === 'Critical') critical++;
                if(p.level === 'High') high++;
                if(p.level === 'Medium') medium++;
                if(p.level === 'Low') low++;
            });
            
            const hostnameStr = host.hostname ? `(${host.hostname})` : '';
            
            let tableRows = host.ports.map(port => `
                <tr>
                    <td>${port.port}</td>
                    <td>${port.protocol}</td>
                    <td>${port.service}</td>
                    <td>${port.version}</td>
                    <td>${port.score}</td>
                    <td><span class="badge ${port.level.toLowerCase()}">${port.level}</span></td>
                </tr>
            `).join('');

            const hostCard = document.createElement('div');
            hostCard.className = 'host-card';
            hostCard.innerHTML = `
                <div class="host-header">Host: ${host.ip} ${hostnameStr}</div>
                <div class="table-responsive">
                    <table>
                        <thead>
                            <tr>
                                <th>Port</th>
                                <th>Protocol</th>
                                <th>Service</th>
                                <th>Version</th>
                                <th>Score</th>
                                <th>Risk</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${tableRows}
                        </tbody>
                    </table>
                </div>
            `;
            hostsContainer.appendChild(hostCard);
        });
        
        // Render Summary
        const stats = [
            { label: 'Hosts', value: data.hosts.length, color: 'text-main' },
            { label: 'Open Ports', value: totalPorts, color: 'text-main' },
            { label: 'Critical', value: critical, color: 'color-critical' },
            { label: 'High', value: high, color: 'color-high' },
            { label: 'Medium', value: medium, color: 'color-medium' },
            { label: 'Low', value: low, color: 'color-low' }
        ];

        stats.forEach(stat => {
            const card = document.createElement('div');
            card.className = 'stat-card';
            card.innerHTML = `
                <div class="stat-value" style="color: var(--${stat.color})">${stat.value}</div>
                <div class="stat-label">${stat.label}</div>
            `;
            summaryCards.appendChild(card);
        });

        scanResults.classList.remove('hidden');
        resultsSection.classList.remove('hidden');
    }
});
