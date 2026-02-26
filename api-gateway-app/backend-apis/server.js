const express = require('express');
const cors = require('cors');

const app = express();
const PORT = 3003;

app.use(cors({ origin: '*' }));
app.use(express.json());

// ══════════════════════════════════════════════════════════════
// TRAFFIC FINES API
// ══════════════════════════════════════════════════════════════

const fines = [
    { id: 'F-1001', plateNumber: 'A 12345 DXB', type: 'Speeding', description: 'Exceeded speed limit by 30 km/h on Sheikh Zayed Road', amount: 1000, currency: 'AED', date: '2026-02-15', status: 'Unpaid', location: 'Sheikh Zayed Road, Dubai' },
    { id: 'F-1002', plateNumber: 'B 67890 AUH', type: 'Red Light', description: 'Ran red light at Al Salam St intersection', amount: 1500, currency: 'AED', date: '2026-02-10', status: 'Paid', location: 'Al Salam Street, Abu Dhabi' },
    { id: 'F-1003', plateNumber: 'C 11223 SHJ', type: 'Illegal Parking', description: 'Parked in no-parking zone near City Centre', amount: 500, currency: 'AED', date: '2026-02-20', status: 'Under Review', location: 'King Faisal Road, Sharjah' },
    { id: 'F-1004', plateNumber: 'A 44556 DXB', type: 'Speeding', description: 'Exceeded speed limit by 20 km/h on E11 Highway', amount: 600, currency: 'AED', date: '2026-01-28', status: 'Unpaid', location: 'E11 Highway, Dubai' },
    { id: 'F-1005', plateNumber: 'D 78901 AJM', type: 'Seatbelt Violation', description: 'Driver not wearing seatbelt', amount: 400, currency: 'AED', date: '2026-02-22', status: 'Paid', location: 'Ajman Corniche Road' },
    { id: 'F-1006', plateNumber: 'A 33445 DXB', type: 'Mobile Phone Usage', description: 'Using mobile phone while driving', amount: 800, currency: 'AED', date: '2026-02-18', status: 'Unpaid', location: 'Al Khail Road, Dubai' },
    { id: 'F-1007', plateNumber: 'E 55667 RAK', type: 'Tailgating', description: 'Following vehicle too closely on highway', amount: 400, currency: 'AED', date: '2026-02-12', status: 'Under Review', location: 'Emirates Road, RAK' },
    { id: 'F-1008', plateNumber: 'B 99001 AUH', type: 'Lane Violation', description: 'Improper lane change without signaling', amount: 200, currency: 'AED', date: '2026-02-25', status: 'Unpaid', location: 'Corniche Road, Abu Dhabi' },
];

app.get('/api/fines', (req, res) => {
    res.json({
        success: true,
        count: fines.length,
        data: fines,
        timestamp: new Date().toISOString(),
        source: 'Traffic Fines Service',
    });
});

app.get('/api/fines/:id', (req, res) => {
    const fine = fines.find(f => f.id === req.params.id);
    if (!fine) return res.status(404).json({ success: false, error: 'Fine not found' });
    res.json({ success: true, data: fine, timestamp: new Date().toISOString() });
});

// ══════════════════════════════════════════════════════════════
// GOLD PRICE API
// ══════════════════════════════════════════════════════════════

function generateGoldPrice(karat, basePerGram) {
    const variation = (Math.random() - 0.5) * 2;
    const pricePerGram = +(basePerGram + variation).toFixed(2);
    const pricePerOunce = +(pricePerGram * 31.1035).toFixed(2);
    const pricePerTola = +(pricePerGram * 11.664).toFixed(2);
    const change24h = +((Math.random() - 0.5) * 4).toFixed(2);

    return {
        karat: `${karat}K`,
        purity: karat === 24 ? '99.9%' : karat === 22 ? '91.6%' : '75.0%',
        pricePerGram,
        pricePerOunce,
        pricePerTola,
        currency: 'AED',
        change24h,
        changePercent: +((change24h / pricePerGram) * 100).toFixed(3),
        trend: change24h >= 0 ? 'up' : 'down',
        lastUpdated: new Date().toISOString(),
    };
}

app.get('/api/gold/24k', (req, res) => {
    res.json({ success: true, data: generateGoldPrice(24, 295.50), timestamp: new Date().toISOString(), source: 'Gold Price Service' });
});

app.get('/api/gold/22k', (req, res) => {
    res.json({ success: true, data: generateGoldPrice(22, 270.80), timestamp: new Date().toISOString(), source: 'Gold Price Service' });
});

app.get('/api/gold/18k', (req, res) => {
    res.json({ success: true, data: generateGoldPrice(18, 221.60), timestamp: new Date().toISOString(), source: 'Gold Price Service' });
});

// ══════════════════════════════════════════════════════════════
// WEATHER API
// ══════════════════════════════════════════════════════════════

const weatherData = {
    uae: {
        country: 'United Arab Emirates',
        code: 'UAE',
        cities: {
            dubai: { city: 'Dubai', temp: 32, humidity: 55, condition: 'Sunny', wind: '15 km/h NW', feelsLike: 35, uvIndex: 9, icon: '☀️' },
            'abu dhabi': { city: 'Abu Dhabi', temp: 33, humidity: 58, condition: 'Partly Cloudy', wind: '12 km/h W', feelsLike: 37, uvIndex: 8, icon: '⛅' },
            sharjah: { city: 'Sharjah', temp: 31, humidity: 60, condition: 'Hazy', wind: '10 km/h NE', feelsLike: 34, uvIndex: 7, icon: '🌤️' },
            ajman: { city: 'Ajman', temp: 30, humidity: 62, condition: 'Sunny', wind: '14 km/h N', feelsLike: 33, uvIndex: 8, icon: '☀️' },
            'ras al khaimah': { city: 'Ras Al Khaimah', temp: 29, humidity: 50, condition: 'Clear', wind: '18 km/h NW', feelsLike: 31, uvIndex: 9, icon: '☀️' },
        },
    },
    india: {
        country: 'India',
        code: 'IN',
        cities: {
            mumbai: { city: 'Mumbai', temp: 30, humidity: 75, condition: 'Humid', wind: '20 km/h SW', feelsLike: 35, uvIndex: 7, icon: '🌤️' },
            delhi: { city: 'Delhi', temp: 22, humidity: 40, condition: 'Clear', wind: '8 km/h NW', feelsLike: 21, uvIndex: 5, icon: '☀️' },
            bangalore: { city: 'Bangalore', temp: 26, humidity: 55, condition: 'Partly Cloudy', wind: '12 km/h E', feelsLike: 27, uvIndex: 6, icon: '⛅' },
            chennai: { city: 'Chennai', temp: 31, humidity: 70, condition: 'Cloudy', wind: '16 km/h SE', feelsLike: 36, uvIndex: 6, icon: '☁️' },
            kolkata: { city: 'Kolkata', temp: 28, humidity: 65, condition: 'Overcast', wind: '10 km/h S', feelsLike: 32, uvIndex: 5, icon: '☁️' },
            hyderabad: { city: 'Hyderabad', temp: 29, humidity: 45, condition: 'Sunny', wind: '11 km/h W', feelsLike: 30, uvIndex: 8, icon: '☀️' },
        },
    },
};

// Add slight randomness to weather
function getWeatherWithVariation(data) {
    return {
        ...data,
        temp: data.temp + Math.round((Math.random() - 0.5) * 4),
        humidity: Math.min(100, Math.max(0, data.humidity + Math.round((Math.random() - 0.5) * 10))),
    };
}

app.get('/api/weather/:country', (req, res) => {
    const country = req.params.country.toLowerCase();
    const data = weatherData[country];
    if (!data) {
        return res.status(404).json({ success: false, error: `Country '${req.params.country}' not found. Available: uae, india` });
    }
    const cities = Object.values(data.cities).map(getWeatherWithVariation);
    res.json({
        success: true,
        country: data.country,
        code: data.code,
        cityCount: cities.length,
        data: cities,
        timestamp: new Date().toISOString(),
        source: 'Weather Service',
    });
});

app.get('/api/weather/:country/:city', (req, res) => {
    const country = req.params.country.toLowerCase();
    const city = req.params.city.toLowerCase();
    const countryData = weatherData[country];
    if (!countryData) {
        return res.status(404).json({ success: false, error: `Country '${req.params.country}' not found` });
    }
    const cityData = countryData.cities[city];
    if (!cityData) {
        return res.status(404).json({ success: false, error: `City '${req.params.city}' not found. Available: ${Object.keys(countryData.cities).join(', ')}` });
    }
    res.json({
        success: true,
        country: countryData.country,
        data: getWeatherWithVariation(cityData),
        timestamp: new Date().toISOString(),
        source: 'Weather Service',
    });
});

// ── Health check ───────────────────────────────────────────
app.get('/health', (req, res) => {
    res.json({ status: 'healthy', services: ['fines', 'gold', 'weather'], uptime: process.uptime() });
});

// ── Start ──────────────────────────────────────────────────
app.listen(PORT, () => {
    console.log(`⚙️  Backend APIs running at http://localhost:${PORT}`);
    console.log('   Routes: /api/fines, /api/gold/{22k,18k,24k}, /api/weather/{uae,india}');
});
