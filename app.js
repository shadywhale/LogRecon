let threatFeed = new Set();

function readFileAsText(file, callback) {
    const reader = new FileReader();
    reader.onload = () => callback(reader.result);
    reader.readAsText(file);
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.innerText = text;
    return div.innerHTML;
}

function processThreatFeed() {
    const rawIpData = document.getElementById('threatIntelInput').value;
    const statusDiv = document.getElementById('feedStatus');

    const ipRegex = /^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/;

    const newIps = rawIpData
        .split('\n')
        .map(ip => ip.trim())
        .filter(ip => ip !== '' && ipRegex.test(ip));

    const newSet = new Set(newIps);

    if (newSet.size === 0) {
        threatFeed.clear();
        statusDiv.innerHTML = `<p class="text-sm text-yellow-300">⚠️ IOC feed is empty or invalid. Paste valid IPs and click "Process IOCs".</p>`;
        return;
    }

    const isSame =
        newSet.size === threatFeed.size &&
        [...newSet].every(ip => threatFeed.has(ip));

    threatFeed = newSet;

    if (isSame) {
        statusDiv.innerHTML = `<p class="text-sm text-yellow-300">ℹ️ No changes to IOC feed.</p>`;
    } else {
        statusDiv.innerHTML = `<p class="text-sm text-green-400">✅ IOC updated. Ready to triage.</p>`;
    }
}

function handleLogUpload(event) {
    const file = event.target.files[0];
    if (!file) return;

    readFileAsText(file, (text) => {
        document.getElementById('logDataInput').value = text;
    });
}

function extractCLFIp(line) {
    const match = line.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/);
    return match ? match[1] : null;
}

function extractSyslogIp(line) {
    const match = line.match(/from (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/);
    return match ? match[1] : null;
}

function extractJsonIp(line) {
    try {
        const obj = JSON.parse(line);
        return obj.src_ip || obj.ip || null;
    } catch {
        return null;
    }
}

function extractAnyIp(line) {
    const match = line.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/);
    return match ? match[1] : null;
}

function checkLogsForMatches() {
    const logData = document.getElementById('logDataInput').value;
    const resultsDiv = document.getElementById('matchResults');

    if (threatFeed.size === 0) {
        resultsDiv.innerHTML = `
            <div class="p-4 bg-yellow-800/30 rounded-lg border border-yellow-600 text-yellow-300">
                🚨 Threat Feed is empty! Paste IOCs and click "Process IOCs".
            </div>
        `;
        return;
    }

    const lines = logData.split('\n').filter(line => line.trim() !== '');
    const matchedEvents = [];

    lines.forEach((line, index) => {
        const sourceIp =
            extractJsonIp(line) ||
            extractSyslogIp(line) ||
            extractCLFIp(line) ||
            extractAnyIp(line);

        if (sourceIp && threatFeed.has(sourceIp)) {
            matchedEvents.push({
                ip: sourceIp,
                line: line.trim(),
                lineNumber: index + 1
            });
        }
    });

    renderMatches(matchedEvents, resultsDiv);
}

function renderMatches(events, resultsDiv) {
    if (events.length === 0) {
        resultsDiv.innerHTML = `
            <div class="p-6 bg-green-700/30 rounded-lg text-center border border-green-600">
                <p class="text-xl font-bold text-green-300">🎉 Clean Result</p>
                <p class="text-green-200">No events matched the current Threat Intelligence Feed.</p>
            </div>
        `;
        return;
    }

    let html = `<p class="text-white text-lg mb-4 font-semibold">Found <span class="text-red-400">${events.length}</span> Match(es)</p>`;
    events.forEach(event => {
        html += `
            <div class="bg-red-900/40 p-4 rounded-lg shadow-lg mb-4 border border-red-700">
                <div class="flex items-center mb-2">
                    <span class="text-xl mr-3 text-red-400">🚨</span>
                    <p class="text-lg font-bold text-red-300">IOC MATCH FOUND</p>
                </div>
                <p class="text-sm text-gray-300">IP: <span class="font-mono bg-red-900 px-2 py-1 rounded text-white">${escapeHtml(event.ip)}</span></p>
                <p class="text-sm text-gray-300">Line ${escapeHtml(event.lineNumber.toString())}:</p>
                <pre class="block text-left whitespace-pre-wrap break-words w-full text-xs p-2 mt-1 rounded text-gray-100 bg-red-900/70 border border-red-800 m-0">${escapeHtml(event.line)}</pre>
            </div>
        `;
    });

    resultsDiv.innerHTML = html;
}

window.onload = function () {
    document.getElementById('processBtn').addEventListener('click', processThreatFeed);
    document.getElementById('checkLogsBtn').addEventListener('click', checkLogsForMatches);
    document.getElementById('logFileInput').addEventListener('change', handleLogUpload);
};
