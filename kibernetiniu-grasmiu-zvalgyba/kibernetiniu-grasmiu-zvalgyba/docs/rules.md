# Rizikos lygio taisyklės (FR4, FR6)

Signalai: taisyklių požymiai (R), URL reputacija (P), LLM vertinimas (L). Lygiai: maža < vidutinė < aukšta.

Taisyklių požymių lygis: požymių svorių suma ≥ 3 → aukšta; 1–2 → vidutinė; 0 → maža.
Svoriai: IP vietoj domeno 2, nuorodos ir teksto neatitikimas 2, kiti požymiai po 1.
Reputacijos lygis (VirusTotal): kenkėjiškų vertinimų ≥ 3 → aukšta; ≥ 1 kenkėjiškas ar įtartinas → vidutinė; kitaip maža.
„nežinoma“ (VT URL nematė) ir „nepasiekiama“ nelaikomi signalu.

Galutinis lygis:
1. Jei bent viena naudota išorinė paslauga (reputacija, LLM) nepavyko arba grąžino netinkamą atsakymą → **neaišku**.
2. Jei turimi signalai skiriasi dviem lygiais (maža ir aukšta) → **neaišku** (prieštaravimas).
3. Kitaip → didžiausias iš turimų signalų (konservatyvus).
