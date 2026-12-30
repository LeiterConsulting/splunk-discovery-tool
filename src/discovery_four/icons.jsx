const art={
 signout:'M10 4H4v16h6 M9 12h12m-5-5 5 5-5 5',
 home:'M3 3h18v18H3z M3 9h18 M10 9v12',
 chat:'M6 4h12q3 0 3 3v9q0 3-3 3H9l-6 3V7q0-3 3-3 M8 9h8m-8 5h5',
 flag:'M5 22V3q4-2 8 0t7 0v11q-3 2-7 0t-8 0',
 map:'M2 10h5v5H2z M17 3h5v5h-5z M17 16h5v5h-5z M7 12h5V5.5h5 M12 12v6.5h5',
 code:'M7 6l-6 6 6 6 M17 6l6 6-6 6 M14 3l-4 18',
 scan:'M8 3H3v5m13-5h5v5M3 16v5h5m13-5v5h-5M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0M12 12l6-5',
 book:'M3 4h5v16H3zM10 4h4v16h-4zM15 5l4-1 3 15-4 1z',
 layers:'M2 7l10-5 10 5-10 5z M2 12l10 5 10-5 M2 17l10 5 10-5',
 grid:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
 file:'M5 2h10l4 4v16H5z M14 2v5h5 M9 12h6m-6 4h6',
 cube:'M12 2l10 5v10l-10 5-10-5V7z M2 7l10 5 10-5 M12 12v10M7 4.5l10 5',
 sliders:'M2 5h3m5 0h12M2 12h11m5 0h4M2 19h5m5 0h10M5 3h5v4H5zM13 10h5v4h-5zM7 17h5v4H7z',
 braces:'M9 3H6v6l-3 3 3 3v6h3 M15 3h3v6l3 3-3 3v6h-3',
 gear:'M9 3l1-2h4l1 3 3 1 2-1 2 4-2 2v4l2 2-2 4-3-1-2 1-1 3h-4l-1-3-3-1-2 1-2-4 2-2v-4L2 8l2-4 3 1z M16 12a4 4 0 1 1-8 0 4 4 0 1 1 8 0',
 right:'M9 5l7 7-7 7', down:'M5 9l7 7 7-7',left:'M15 5l-7 7 7 7',arrow:'M3 12h18m-7-7 7 7-7 7',
 up:'M12 21V3m-7 7 7-7 7 7',out:'M5 19L19 5H7M19 5v12',exit:'M5 5l14 14M5 19L19 5',
 share:'M12 15V2m-5 5 5-5 5 5M5 10H3v11h18V10h-2',tick:'M4 12l5 6L21 5',
 search:'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0 M15 15l6 6',menu:'M3 5h18M3 12h18M3 19h18',
 lock:'M5 10h14v11H5zM8 10V7a4 4 0 1 1 8 0v3 M12 14v3',
 save:'M6 3h12v18l-6-4-6 4z',copy:'M8 8h13v13H8zM16 4V2H3v14h2',play:'M6 3l14 9-14 9z',
 spark:'M12 2l2 8 8 2-8 2-2 8-2-8-8-2 8-2z',
 expand:'M3 9V3h6M15 3h6v6M3 15v6h6M15 21h6v-6',clock:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M12 6v6l4 2',
 download:'M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5',database:'M3 6a9 4 0 1 1 18 0A9 4 0 1 1 3 6v12a9 4 0 1 0 18 0V6M3 12a9 4 0 1 0 18 0',
 dot:'M20 12a8 8 0 1 1-16 0 8 8 0 1 1 16 0',plus:'M12 4v16M4 12h16'
}
function I({n,size=18}){return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={art[n]}/></svg>}
function Mark({size=32}){return <svg width={size} height={size} viewBox="-17 -17 34 34" fill="none" aria-hidden="true">{Array.from({length:13},(_,i)=><path key={i} d="M5.7 4L15 0" stroke="currentColor" strokeWidth="2.7" strokeLinecap="round" transform={'rotate('+i*360/13+')'}/>)}</svg>}
