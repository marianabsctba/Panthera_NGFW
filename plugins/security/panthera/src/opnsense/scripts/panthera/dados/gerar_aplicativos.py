#!/usr/bin/env python3
"""Fonte do catálogo de aplicativos. Edite aqui e rode para gerar aplicativos.json."""
import json
import os

C = {
    'Redes sociais': 'Facebook:facebook.com,fbcdn.net,fb.com|Instagram:instagram.com,cdninstagram.com|TikTok:tiktok.com,tiktokv.com,tiktokcdn.com,byteoversea.com,ibytedtok.com|X (Twitter):twitter.com,x.com,twimg.com,t.co|LinkedIn:linkedin.com,licdn.com|Pinterest:pinterest.com,pinimg.com|Reddit:reddit.com,redd.it,redditmedia.com,redditstatic.com|Snapchat:snapchat.com,sc-cdn.net|Threads:threads.net,threads.com|Kwai:kwai.com,kwai-pro.com,kwaicdn.com|Tumblr:tumblr.com|Bluesky:bsky.app,bsky.social|Mastodon:mastodon.social',
    'Mensagens': 'WhatsApp:whatsapp.com,whatsapp.net,wa.me|Telegram:telegram.org,t.me,telegram.me,web.telegram.org|Signal:signal.org,whispersystems.org|Discord:discord.com,discord.gg,discordapp.com,discordapp.net|Messenger:messenger.com,m.me|WeChat:wechat.com,weixin.qq.com|Viber:viber.com|Slack:slack.com,slack-edge.com,slack-msgs.com|LINE:line.me,line-scdn.net',
    'Vídeo e TV': 'YouTube:youtube.com,youtu.be,ytimg.com,googlevideo.com,youtube-nocookie.com|Netflix:netflix.com,nflxvideo.net,nflximg.net,nflxext.com|Prime Video:primevideo.com,aiv-cdn.net,amazonvideo.com|Disney+:disneyplus.com,disney-plus.net,dssott.com,bamgrid.com|Max:max.com,hbomax.com,hbomaxcdn.com|Globoplay:globoplay.globo.com,globoplay.com|Twitch:twitch.tv,ttvnw.net,jtvnw.net|Vimeo:vimeo.com,vimeocdn.com|Dailymotion:dailymotion.com,dmcdn.net|Pluto TV:pluto.tv|Crunchyroll:crunchyroll.com|Paramount+:paramountplus.com|Apple TV+:tv.apple.com|Mercado Play:play.mercadolivre.com.br|Kick:kick.com',
    'Música e áudio': 'Spotify:spotify.com,scdn.co,spotifycdn.com|Deezer:deezer.com,dzcdn.net|SoundCloud:soundcloud.com,sndcdn.com|Apple Music:music.apple.com|Tidal:tidal.com',
    'Jogos': 'Steam:steampowered.com,steamcommunity.com,steamstatic.com,steamcontent.com|Epic Games:epicgames.com,epicgames.dev,fortnite.com|Roblox:roblox.com,rbxcdn.com|Riot Games:riotgames.com,leagueoflegends.com,playvalorant.com,pvp.net|PlayStation:playstation.com,playstation.net|Xbox:xbox.com,xboxlive.com|Nintendo:nintendo.net,nintendo.com|Battle.net:battle.net,blizzard.com|EA:ea.com,origin.com|Minecraft:minecraft.net,mojang.com|Free Fire:garena.com,freefiremobile.com|Supercell:supercell.com,clashroyaleapp.com',
    'Inteligência artificial': 'ChatGPT:chatgpt.com,openai.com,oaistatic.com,oaiusercontent.com|Gemini:gemini.google.com,generativelanguage.googleapis.com|Copilot:copilot.microsoft.com,githubcopilot.com|DeepSeek:deepseek.com|Perplexity:perplexity.ai|Grok:grok.com,x.ai|Meta AI:meta.ai|Mistral:mistral.ai|Hugging Face:huggingface.co,hf.co|Character.AI:character.ai|Midjourney:midjourney.com|Poe:poe.com|Qwen:qwen.ai,chat.qwen.ai|Kimi:kimi.com,moonshot.cn,moonshot.ai',
    'Arquivos na nuvem': 'Google Drive:drive.google.com,docs.google.com,drive.usercontent.google.com|Dropbox:dropbox.com,dropboxusercontent.com,dropboxstatic.com|OneDrive:onedrive.live.com,onedrive.com,1drv.ms|Box:box.com,boxcdn.net|Mega:mega.nz,mega.io,mega.co.nz|WeTransfer:wetransfer.com,we.tl|MediaFire:mediafire.com|iCloud:icloud.com,icloud-content.com|Terabox:terabox.com,1024terabox.com|Pastebin:pastebin.com|Gofile:gofile.io|Transfer.sh:transfer.sh|Catbox:catbox.moe|Proton Drive:drive.proton.me',
    'Acesso remoto': 'TeamViewer:teamviewer.com|AnyDesk:anydesk.com,net.anydesk.com|RustDesk:rustdesk.com|Chrome Remote Desktop:remotedesktop.google.com,remotedesktop-pa.googleapis.com|LogMeIn e GoTo:logmein.com,logmeinrescue.com,goto.com,gotomypc.com|Splashtop:splashtop.com|ScreenConnect:screenconnect.com|Atera:atera.com|Supremo:supremocontrol.com,nanosystems.it|Parsec:parsec.app|ngrok:ngrok.com,ngrok.io,ngrok-free.app|Túneis da Cloudflare:trycloudflare.com,argotunnel.com',
    'VPN e anonimato': 'NordVPN:nordvpn.com,nordcdn.com|ExpressVPN:expressvpn.com|Surfshark:surfshark.com|Proton VPN:protonvpn.com,protonvpn.ch|CyberGhost:cyberghostvpn.com|Private Internet Access:privateinternetaccess.com|Windscribe:windscribe.com|TunnelBear:tunnelbear.com|Hola:hola.org|Mullvad:mullvad.net|Tor:torproject.org|Psiphon:psiphon.ca,psiphon3.com|Ultrasurf:ultrasurf.us|Cloudflare WARP:cloudflareclient.com|Opera VPN:sec-tunnel.com',
    'DNS cifrado': 'DNS sobre HTTPS público:dns.google,cloudflare-dns.com,one.one.one.one,dns.quad9.net,doh.opendns.com,dns.adguard-dns.com,dns.nextdns.io,doh.cleanbrowsing.org,doh.mullvad.net',
    'Torrent': 'Sites de torrent:thepiratebay.org,1337x.to,rarbg.to,yts.mx,torrentgalaxy.to,nyaa.si,limetorrents.lol|Clientes de torrent:utorrent.com,bittorrent.com,qbittorrent.org,transmissionbt.com|Rastreadores:opentrackr.org,openbittorrent.com,stealth.si',
    'Apostas': 'Bet365:bet365.com,bet365.bet.br|Betano:betano.com,betano.com.br,betano.bet.br|Blaze:blaze.com,blaze.bet.br|Sportingbet:sportingbet.com,sportingbet.bet.br|Betfair:betfair.com,betfair.bet.br|KTO:kto.com,kto.bet.br|Superbet:superbet.com,superbet.bet.br|Pixbet:pixbet.com,pix.bet.br|Todas as bets .bet.br:bet.br|Stake:stake.com,stake.bet.br|Novibet:novibet.com,novibet.bet.br',
    'Compras': 'Mercado Livre:mercadolivre.com.br,mercadolibre.com,mlstatic.com|Shopee:shopee.com.br,shopee.com|Amazon (loja):amazon.com.br|AliExpress:aliexpress.com,aliexpress.us|Shein:shein.com,ltwebstatic.com|Temu:temu.com|Magalu:magazineluiza.com.br,magalu.com|OLX:olx.com.br|eBay:ebay.com,ebaystatic.com',
    'Reuniões': 'Zoom:zoom.us,zoom.com,zoomgov.com|Microsoft Teams:teams.microsoft.com,teams.live.com,teams.cloud.microsoft|Google Meet:meet.google.com|Webex:webex.com,wbx2.com|Jitsi Meet:meet.jit.si',
    'E-mail pessoal': 'Gmail:mail.google.com,gmail.com|Outlook.com:outlook.live.com,hotmail.com|Yahoo Mail:mail.yahoo.com|Proton Mail:mail.proton.me,protonmail.com|UOL e BOL Mail:email.uol.com.br,email.bol.uol.com.br|Tuta:tuta.com,tutanota.com',
    'Encontros': 'Tinder:tinder.com,gotinder.com|Badoo:badoo.com,bumbcdn.com|Bumble:bumble.com|Happn:happn.com|Grindr:grindr.com,grindr.mobi|Hinge:hinge.co',
    'Conteúdo adulto': 'Pornhub:pornhub.com,phncdn.com|XVideos:xvideos.com,xvideos-cdn.com|XNXX:xnxx.com,xnxx-cdn.com|xHamster:xhamster.com,xhcdn.com|RedTube:redtube.com|OnlyFans:onlyfans.com|Privacy:privacy.com.br|Câmeras ao vivo:chaturbate.com,stripchat.com,cam4.com',
    'Criptomoedas': 'Binance:binance.com,bnbstatic.com|Coinbase:coinbase.com|Mercado Bitcoin:mercadobitcoin.com.br,mercadobitcoin.net|Kraken:kraken.com|Mineração:nanopool.org,ethermine.org,f2pool.com,supportxmr.com,minexmr.com,2miners.com,nicehash.com,moneroocean.stream,hashvault.pro',
}


def codigo(nome):
    troca = str.maketrans('áàâãéêíóôõúç+', 'aaaaeeiooouc-')
    limpo = ''.join(c if c.isalnum() else '-' for c in nome.lower().translate(troca))
    return '-'.join(p for p in limpo.split('-') if p)


aplicativos = []
for categoria, texto in C.items():
    for item in texto.split('|'):
        nome, dominios = item.split(':')
        aplicativos.append({'id': codigo(nome), 'nome': nome, 'categoria': categoria, 'dominios': dominios.split(',')})
assert len({a['id'] for a in aplicativos}) == len(aplicativos), 'código repetido'
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'aplicativos.json'), 'w', encoding='utf-8', newline='\n') as f:
    json.dump({'aplicativos': aplicativos}, f, ensure_ascii=False, indent=1)
print(len(aplicativos), 'aplicativos em', len(C), 'categorias')
