
var oReloadTimer = null;
var oCounterTimer = null;

function reloadDocument() {
	if(!withquery) history.pushState('', document.title, window.location.pathname);
	else if (window.location.href.match(/(&amp;|&)action=\w+/)) history.pushState('', document.title, window.location.href.replace(/(&amp;|&)action=\w+/,''));
	window.location.reload();
};

function cdpause() {
	clearTimeout(oReloadTimer);
};

function randomstring(L){
    // Hexadecimal key
    var chars = "0123456789ABCDEF";
    var string_length = 16;
    var randomstring = '';
    for (var i=0; i < string_length; i++) {
        var rnum = Math.floor(Math.random() * chars.length);
        randomstring += chars.substring(rnum,rnum+1);
    }
    document.getElementById("randomfield").value = randomstring;
    return randomstring;
};

function runReloadCounter() {
	var oReloadContent = document.getElementById("ReloadContent");
	if (oReloadContent) {
		if (counter < 0) {
			counter = counterfull;
		}
		counter--;
	}
};

function initDoc() {
	if (typeof counterfull === 'undefined' || !counterfull) return;
	if (oReloadTimer) window.clearInterval(oReloadTimer);
	oReloadTimer = window.setInterval(reloadDocument, counterfull * 1000);
	if (oCounterTimer) window.clearInterval(oCounterTimer);
	oCounterTimer = window.setInterval(runReloadCounter, 1000);
};

function gotosite(Action) {
	window.location.href = Action;
}

/* Helpers matching server-side application/x-www-form-urlencoded encoding (+ for spaces) */
function decodeFormComponent(str) {
	if (str == null) return '';
	try {
		return decodeURIComponent(String(str).replace(/\+/g, ' '));
	} catch (e) {
		return String(str).replace(/\+/g, ' ');
	}
}

function encodeFormComponent(str) {
	return encodeURIComponent(String(str == null ? '' : str)).replace(/%20/g, '+');
}

/* Function for add new reader/user in readers.html/userconfig.html */
function addinsert() {
	cdpause();
	$("#searchTable").fadeOut('fast', function() {
		$("#newinsert").fadeIn('fast');
	});
}

/* Function for add new reader/user in readers.html/userconfig.html  */
function chkinsert(chkvalue) {
	if (existing_inserts.indexOf(encodeURIComponent(chkvalue)) != -1 ||
		existing_inserts.indexOf(encodeFormComponent(chkvalue)) != -1) {
		alert('Entry "' + chkvalue + '" already exists!');
		return false;
	}
}

/* Function for del entry in readers.html/userconfig.html  */
function cleaninsert(deleteinsert) {
	var target = decodeFormComponent(deleteinsert);
	var tmp_array = existing_inserts.slice();
	existing_inserts.length = 0;
	var i2 = 0;
	for (var i = 0; i < tmp_array.length; i++) {
		if (tmp_array[i] != deleteinsert && decodeFormComponent(tmp_array[i]) != target) {
			existing_inserts[i2] = tmp_array[i];
			i2++; 
		}
	}
}

function isPageHidden() {
	return typeof document !== 'undefined' && document.hidden === true;
}

function fadeInSafe($el, duration) {
	if (!$el || !$el.length) return;
	$el.stop(true, false);
	if (isPageHidden()) {
		$el.show();
	} else {
		$el.fadeIn(duration || 'slow');
	}
}

function fadeOutAndRemove($el, duration) {
	if (!$el || !$el.length) return;
	if (isPageHidden()) {
		$el.stop(true, false).remove();
	} else if (!$el.data('removing')) {
		$el.data('removing', true).stop(true, false).fadeOut(duration || 'slow', function () {
			$(this).remove();
		});
	}
}

function setTextIfChanged($el, val) {
	var s = (val == null) ? '' : String(val);
	if ($el.length && $el.text() !== s) {
		$el.text(s);
	}
}

function setAttrIfChanged($el, name, val) {
	var s = (val == null) ? '' : String(val);
	if ($el.length && $el.attr(name) !== s) {
		$el.attr(name, s);
	}
}

var beep = (function () {
	var contextClass = (window.AudioContext || 
						window.webkitAudioContext || 
						window.mozAudioContext || 
						window.oAudioContext || 
						window.msAudioContext);
	if (contextClass) {
		var ctx = null;
		// 0 = idle, 1 = resume pending from beep(), 2 = resume pending from user gesture
		var resumeState = 0;

		function ensureContext() {
			if (!ctx) {
				try {
					ctx = new contextClass();
				} catch (e) {
					return null;
				}
			}
			return ctx;
		}

		function clearResume() {
			resumeState = 0;
		}

		function tryResume(audioCtx, fromGesture) {
			if (!audioCtx || audioCtx.state !== 'suspended' || typeof audioCtx.resume !== 'function') {
				return;
			}
			var targetState = fromGesture ? 2 : 1;
			if (resumeState >= targetState) {
				return;
			}
			resumeState = targetState;
			try {
				var p = audioCtx.resume();
				if (p && typeof p.then === 'function') {
					p.then(clearResume, clearResume);
				} else {
					clearResume();
				}
			} catch (e) {
				clearResume();
			}
		}

		var fn = function (duration, freq, vol, finishedCallback) {
			duration = +duration;

			if (typeof finishedCallback != "function") {
				finishedCallback = function () {};
			}

			var audioCtx = ensureContext();
			if (!audioCtx) {
				finishedCallback();
				return;
			}

			if (audioCtx.state && audioCtx.state !== 'running') {
				if (audioCtx.state === 'suspended') {
					tryResume(audioCtx, false);
				}
				finishedCallback();
				return;
			}
			clearResume();

			var osc = audioCtx.createOscillator();
			var gainNode = audioCtx.createGain();
			osc.connect(gainNode);
			gainNode.connect(audioCtx.destination);
			gainNode.gain.value = vol;
			osc.frequency.value = freq; // value in hertz
			osc.detune.value = 100; // value in cents
			osc.onended = function () {
				try { osc.disconnect(); } catch (e) {}
				try { gainNode.disconnect(); } catch (e) {}
			};
			osc.start(0);

			setTimeout(function () {
				try { osc.stop(0); } catch (e) {}
				finishedCallback();
			}, duration);
		};

		fn.unlock = function () {
			var audioCtx = ensureContext();
			if (audioCtx && audioCtx.state === 'suspended') {
				tryResume(audioCtx, true);
			}
		};

		fn.isRunning = function () {
			return !!(ctx && (!ctx.state || ctx.state === 'running'));
		};

		return fn;
	} else {
		var noop = function (duration, freq, vol, finishedCallback) {
			if (typeof finishedCallback == "function") {
				finishedCallback();
			}
		};
		noop.unlock = function () {};
		noop.isRunning = function () { return true; };
		return noop;
	}
})();

String.prototype.toHHMMSS = function () {
	if (this.length < 1) {
		return ''
	}
	var sec_num = parseInt(this, 10); // don't forget the second param
	var years = Math.floor(sec_num / (86400*365));
	var days = Math.floor(sec_num / 86400);
	var hours = Math.floor(sec_num / 3600);
	var minutes = Math.floor((sec_num - (hours * 3600)) / 60);
	var seconds = sec_num - (hours * 3600) - (minutes * 60);
	hours = hours - (24 * days);
	days = days - (365 * years);
	if (years < 1) {
		years = "";
	} else {
		years = years + "y ";
	}
	if (days < 1) {
		days = "";
	} else {
		days = days + "d ";
	}
	if (hours < 10) {
		hours = "0" + hours;
	}
	if (minutes < 10) {
		minutes = "0" + minutes;
	}
	if (seconds < 10) {
		seconds = "0" + seconds;
	}
	var time = years + days + hours + ':' + minutes + ':' + seconds;
	return time;
}

function runden(value) {
	var k = (Math.round(value * 100) / 100).toString();
	k += (k.indexOf('.') == -1) ? '.00' : '00';
	return k.substring(0, k.indexOf('.') + 3);
}

/*
 * General: Eventhandler
 */
$(function () {
	// Pollinterval UP
	$("#inc").click(function () {
		if (pollintervall > 98000 || polling) return;
		$(":text[name='pintervall']").val(Number($(":text[name='pintervall']").val()) + 1);
		pollintervall = $(":text[name='pintervall']").val() * 1000;
		if (!nostorage) {
			sessionStorage.pollintervall = pollintervall;
		}
	});
	// Pollinterval PAUSE
	$("#polling").click(function () {
		if (polling < 1) {
			polling = 1;
			clearTimeout(timer_ID);
			pollPausedByVisibility = false;
			$(":text[name='pintervall']").val('--');
			$('#polling').attr('class','pollingdisabled');
			$('#inc, #dec').attr('disabled','disabled');
		} else {
			polling = 0;
			$(":text[name='pintervall']").val(pollintervall/1000);
			$('#polling').attr('class','pollingenabled');
			$('#inc, #dec').removeAttr('disabled');
			scheduleNextPoll(pollintervall);
		}
		if (!nostorage) {
			sessionStorage.polling = polling;
		}
	});
	// Pollinterval DOWN
	$("#dec").click(function () {
		if (pollintervall < 2000 || polling) return;
		$(":text[name='pintervall']").val(Number($(":text[name='pintervall']").val()) - 1);
		pollintervall = $(":text[name='pintervall']").val() * 1000;
		if (!nostorage) {
			sessionStorage.pollintervall = pollintervall;
		}
	});
	// Hover for showing Chart on Statuspage
	$('table.status').on('mouseover', 'tr > td.statuscol14', function (e) {
		var uid = '#' + $(this).parent().attr('id');
		if ('pcr'.indexOf($(uid).attr('class')) >= 0) {
			if ($(uid).data('ecmhistory')) {
				var head = $(uid + ' > td:nth-child(3)').attr('title').indexOf('(') > -1 ? $(uid + ' > td:nth-child(3)').attr('title').substring(0, $(uid + ' > td:nth-child(3)').attr('title').indexOf('(')-1) : $(uid + ' > td:nth-child(3)').attr('title');
				$('#charthead').text(head + ' History');
				$("#graph").html('');
				var arry = $(uid).data('ecmhistory').split(",");
				$.each(arry, function (index, value) {
					$("#graph").append(generateBar(value));
				});
				$("#chart").show();
			}
			$("#chart").offset({
				left: e.pageX + 20,
				top: e.pageY - 20
			});
		}
	});
	// Mousout for hiding Chart on Statuspage
	$('table.status').on('mouseout', 'tr > td.statuscol14', function () {
		$("#chart").hide();
	});
	
	$("#add1regex").click(function () {
		if (MAX_SEARCH_PATTERN > 98) return;
		MAX_SEARCH_PATTERN++;
		if (!nostorage) localStorage.MAX_SEARCH_PATTERN = MAX_SEARCH_PATTERN;
		var i = MAX_SEARCH_PATTERN;
		var beep_disabled = ' disabled="disabled" title="Not supported by your browser"';
		var contextClass = (window.AudioContext || window.webkitAudioContext || window.mozAudioContext || window.oAudioContext || window.msAudioContext);
		if (contextClass) { beep_disabled = ''; }
		var prefix = "0";
		if ( i > 9 ) { prefix = ""; }
		$('<LI class="regex" id="regexrow' + i + '">Search' + prefix + i + ': <input type="text" name="regex' + i + '" class="regexinput" ID="regex' + i + '" value=""> Found only: <input type="checkbox" id="whitelisted' + i + '"><label></label> Hide: <input type="checkbox" id="hidden' + i + '"><label></label> Back Color: <input size="7" maxlength="7" type="text" name="color' + i + '" class="colorinput" ID="color' + i + '" value=""> Color: <input size="7" maxlength="7" type="text" name="fcolor' + i + '" class="colorinput" ID="fcolor' + i + '" value=""> Beep: <input type="checkbox" id="beep' + i + '"' + beep_disabled +'><label></label></LI>').insertBefore(".regexdata_save");
		$('#color' + i).val($('.colorPicker_def_color').css('color'));
		$('#fcolor' + i).val($('.colorPicker_def_fcolor').css('color'));
		$('#color' + i).colorPicker();
		$('#fcolor' + i).colorPicker();
	});

	$("#del1regex").click(function () {
		var i = MAX_SEARCH_PATTERN;
		if (i < 2) return;
		if ($('#regex' + i).val() != '') if (!confirm('Search' + i + ' is not empty! Delete?')) return;
		var colorPalette = $('#color' + i).data('paletteId');
		var fcolorPalette = $('#fcolor' + i).data('paletteId');
		if (colorPalette) $('#' + colorPalette).remove();
		if (fcolorPalette) $('#' + fcolorPalette).remove();
		$("#regexrow" + i).remove();
		if (!nostorage) {
			localStorage.removeItem('regex' + i);
			localStorage.removeItem('color' + i);
			localStorage.removeItem('fcolor' + i);
			localStorage.removeItem('whitelisted' + i);
			localStorage.removeItem('hidden' + i);
			localStorage.removeItem('beep' + i);
		
		}
		MAX_SEARCH_PATTERN--;
		if (!nostorage) localStorage.MAX_SEARCH_PATTERN = MAX_SEARCH_PATTERN;
	});

	$("#regexok").click(function () {
		if (nostorage) return;
		for (var i = 1; i < MAX_SEARCH_PATTERN + 1; i++) {
			var pattern = $('#regex' + i).val();
			if (pattern) {
				var color = $('#color' + i).val();
				var fcolor = $('#fcolor' + i).val();
			} else {
				var color = '';
				var fcolor = '';
			}
			localStorage['regex' + i] = pattern ? pattern : '';
			localStorage['color' + i] = color ? color : '';
			localStorage['fcolor' + i] = fcolor ? fcolor : '';
			localStorage['whitelisted' + i] = $('#whitelisted' + i).prop('checked') ? '1' : '0';
			localStorage['hidden' + i] = $('#hidden' + i).prop('checked') ? '1' : '0';
			localStorage['beep' + i] = $('#beep' + i).prop('checked') ? '1' : '0';
		}

	});

	$("#regexreset").click(function () {

		if (confirm('Delete all Filters and Colors?')) {
			for (var i = 1; i < MAX_SEARCH_PATTERN + 1; i++) {
				$('#regex' + i).val('');
				$('#whitelisted' + i).prop('checked', false);
				$('#hidden' + i).prop('checked', false);
				$('#color' + i).val($('.colorPicker_def_color').css('color'));
				$('#color' + i).change();
				$('#fcolor' + i).val($('.colorPicker_def_fcolor').css('color'));   
				$('#fcolor' + i).change();
				$('#beep' + i).prop('checked', false);
				if (!nostorage) {
					localStorage['regex' + i] = '';
					localStorage['color' + i] = '';
					localStorage['fcolor' + i] = '';
					localStorage['whitelisted' + i] = '0';
					localStorage['hidden' + i] = '0';
					localStorage['beep' + i] = '0';
				}
			}
		}

	});

	$(".sizemls a, .sizeml a").click(function () {
		maxloglines = parseInt($(this).attr('sendval'), 10);
		$("#sizemfrom").text(' Switch displayed log lines from ' + maxloglines + ' to ');
		for (var i = 32; i <= 1024; i *= 2) {
			$("#sizem" + i).attr('class', (maxloglines == i) ? 'sizemls' : 'sizeml');
		}
		return false;
	});
	
	$(".debugls a, .debugl a").click(function () {
		var sendval = $(this).attr('sendval');
		parameters = parameters.replace(/&debug=[^&]*/g, '') + "&debug=" + encodeURIComponent(sendval);
		return false;
	});

	$("#savelog").on('click', function (event) {
		event.preventDefault();
		var txt = '';
		$("#livelogdata li").each(function () {
			txt += $(this).text() + '\n';
		});
		if (window.Blob && window.URL && window.URL.createObjectURL) {
			var blob = new Blob([txt], { type: 'text/plain;charset=utf-8' });
			var url = window.URL.createObjectURL(blob);
			var a = document.createElement('a');
			a.href = url;
			a.download = 'ncam-livelog.log';
			document.body.appendChild(a);
			a.click();
			document.body.removeChild(a);
			setTimeout(function () { window.URL.revokeObjectURL(url); }, 1000);
		}
	});

	$("#showhidesettings").click(function () {
		if ($("#showhidesettings").val() == 'Show Settings') {
			$("#showhidesettings").val('Hide Settings');
			$("#regexdata").fadeIn('fast');
		} else {
			$("#showhidesettings").val('Show Settings');
			$("#regexdata").fadeOut('fast');
		}
	});

	$('#regexdatainput').on('change', 'input[id^="beep"]', function () {
		if (this.checked) {
			beep.unlock();
		}
	});

	$("#stoplog").click(function () {
		if ($("#stoplog").val() == 'Stop Log') {
			$("#stoplog").val('Start Log');
			stoppoll = 1;
			clearTimeout(timer_ID);
			pollPausedByVisibility = false;
		} else {
			$("#stoplog").val('Stop Log');
			stoppoll = 0;
			waitForMsg();
		}
	});

	$("#onlineidle").click(function () {
		if ($("#onlineidle").text() == 'Login*') {
			$("#onlineidle")
				.text('Online & Idle*')
				.attr('title', 'Login info (click to switch)');
		} else {
			$("#onlineidle")
				.text('Login*')
				.attr('title', 'Online & Idle info (click to switch)');
		}
		if (!nostorage) localStorage.loi = $("#onlineidle").text();
		waitForMsg();
	});

	// delegated confirm dialog for data-confirm attributes
	$(document).on('click', '[data-confirm]', function (e) {
		var msg = $(this).attr('data-confirm');
		if (msg && !confirm(msg)) {
			e.preventDefault();
			return false;
		}
	});

	// switch reader ON/OFF
	$("a.switchreader").click(function (e) {
		e.preventDefault();
		var $link = $(this);
		var extra = '&label=' + encodeURIComponent($link.data('reader-name')) + '&action=' + encodeURIComponent($link.data('next-action'));
		var rowid = '#' + $link.data('md5');
		var img = $link.children("img");
		waitForMsg(extra, function () {
			if ($link.data('next-action') == 'enable') {
				$link.data('next-action', 'disable').attr('title', 'Disable Reader: ' + $link.data('reader-name') + $link.data('desc'));
			$(rowid).attr('class', 'undefined');
			$(rowid + ' > td.readercol19').text('enabled');
			img.attr('src', 'image?i=ICDIS').attr('alt', 'Disable');
		} else {
			$link.data('next-action', 'enable').attr('title', 'Enable Reader: ' + $link.data('reader-name') + $link.data('desc'));
			$(rowid).attr('class', 'disabled');
			$(rowid + ' > td.readercol19').text('offline (disabled)');
			img.attr('src', 'image?i=ICENA').attr('alt', 'Enable');
		}
		});
	});

	// delete reader
	$("a.deletereader").click(function (e) {
		e.preventDefault();
		var $link = $(this);
		if (confirm("Delete Reader " + $link.data('reader-name') + "?")) {
			var extra = '&label=' + encodeURIComponent($link.data('reader-name')) + '&action=' + encodeURIComponent($link.data('next-action'));
			waitForMsg(extra, function () {
				cleaninsert($link.data('reader-name'));
				fadeOutAndRemove($('#' + $link.data('md5')), 'slow');
			});
		}
	});

	// switch user ON/OFF
	$("a.switchuser").click(function (e) {
		e.preventDefault();
		var $link = $(this);
		var extra = '&user=' + encodeURIComponent($link.data('user-name')) + '&action=' + encodeURIComponent($link.data('next-action'));
		var rowid = '#' + $link.data('md5');
		var img = $link.children("img");
		waitForMsg(extra, function () {
			if ($link.data('next-action') == 'enable') {
				$link.data('next-action', 'disable').attr('title', 'Disable User: ' + $link.data('user-name') + $link.data('desc'));
			$(rowid).attr('class', 'offline');
			$(rowid + ' > td.usercol2').text('offline');
			img.attr('src', 'image?i=ICDIS').attr('alt', 'Disable');
		} else {
			$link.data('next-action', 'enable').attr('title', 'Enable User: ' + $link.data('user-name') + $link.data('desc'));
			$(rowid).attr('class', 'disabled');
			$(rowid + ' > td.usercol2').text('offline (disabled)');
			img.attr('src', 'image?i=ICENA').attr('alt', 'Enable');
		}
		});
	});

	// reset user stats
	$("a.resetuser").click(function (e) {
		e.preventDefault();
		var $link = $(this);
		if (confirm("Reset Stats for " + $link.data('user-name') + "?")) {
			var extra = '&user=' + encodeURIComponent($link.data('user-name')) + '&action=' + encodeURIComponent($link.data('next-action'));
			waitForMsg(extra);
		}
	});

	// delete user
	$("a.deleteuser").click(function (e) {
		e.preventDefault();
		var $link = $(this);
		if (confirm("Delete User " + $link.data('user-name') + "?")) {
			var extra = '&user=' + encodeURIComponent($link.data('user-name')) + '&action=' + encodeURIComponent($link.data('next-action'));
			waitForMsg(extra, function () {
				cleaninsert($link.data('user-name'));
				fadeOutAndRemove($('#' + $link.data('md5')), 'slow');
			});
		}
	});

	// search related events
	$("#searchTerm").keyup(function () {
		var value = $("#searchTerm").val().toLowerCase().trim();
		$("#dataTable tr").each(function (index) {
			if (!index) return;
			$(this).find("td").each(function () {
				var id = (($(this).data('sort-value') == undefined || $(this).hasClass("usercol2")) ? $(this).text() : $(this).data('sort-value').toString()).toLowerCase().trim();
				var not_found = (id.indexOf(value) == -1);
				$(this).closest('tr').toggle(!not_found);
				return not_found;
			});
		});
	});

	$("#searchTerm").click(function () {
		cdpause();
	});

	$("#searchTerm").blur(function () {
		initDoc();
	});

	var table = $('#dataTable').stupidtable();

	table.bind('beforetablesort', function (event, data) {
		lockpoll = 1;
		table.addClass("disabledtable");
	});

	table.bind('aftertablesort', function (event, data) {
		// data.column - the index of the column sorted after a click
		// data.direction - the sorting direction (either asc or desc)
		lockpoll = 0;
		table.removeClass("disabledtable");
	});

	// copy emm to single write emm
	$("a.tosingleemm").click(function (e) {
		var ins_emm = (/\s+[0-9a-fA-F]+\s+([0-9a-fA-F]+)\s+/).exec($(this).text());
		$('#singleemm').val(ins_emm[1]);
		$('#singleemm').change();
	});
});

/*
 * General: Update page footer and failbannotifier
 */
function updateFooter(data) {
	setTextIfChanged($("#curtime"), ' ' + data.ncam.curdate + ' | ' + data.ncam.curtime + ' ');
	setTextIfChanged($("#runtime"), ' ' + data.ncam.runtime);
	setTextIfChanged($("#uptime"), ' ' + data.ncam.uptime);

	var $fbSpan = $("#fbnotifier > span.span_notifier");
	if ($fbSpan.length) {
		if (data.ncam.failbannotifier > 0) {
			setTextIfChanged($fbSpan, data.ncam.failbannotifier);
		}
		else {
			$fbSpan.remove();
		}
	}
	else if (data.ncam.failbannotifier > 0) {
		$("#fbnotifier")
			.append('<SPAN CLASS="span_notifier">'+ data.ncam.failbannotifier + '</SPAN>');
	}
}

/*
 *	identfy an element within string of elements
 */
var poll_excluded;

function is_nopoll(value) {
	return (poll_excluded.indexOf(value) > (-1)) ? true : false;
}

/*
 * Userpage Functions: Update Page
 */
function updateUserpage(data) {

	// update user lines
	$.each(data.ncam.users, function (i, item) {
		var uid = "#" + item.user.usermd5;
		poll_excluded = ($(uid).attr('nopoll') != undefined) ? $(uid).attr('nopoll') : '';

		switch (item.user.classname) {
		case 'online':
			$(uid).attr('class', item.user.classname);

			if (!is_nopoll('usercol1')) {
				if ($(uid + " td.usercol1 > span.span_notifier").length) {
					if(item.user.unotify){
						$(uid + " td.usercol1 > span.span_notifier")
							.text(item.user.unotify);
					}
					else {
						$(uid + " td.usercol1 > span.span_notifier").remove();
					}
				}
				else if(item.user.unotify) {
					$(uid + " td.usercol1")
						.append('<SPAN CLASS="span_notifier">'+ item.user.unotify + '</SPAN>');
				}
			}

			if (!is_nopoll('usercol2')) {
				$(uid + " td.usercol2")
					.attr('title', item.user.stats.expectsleep != 'undefined' ? (item.user.stats.expectsleep > 0 ? 'Sleeping in ' + item.user.stats.expectsleep + ' minutes' : 'Sleeping') : '')
					.data('sort-value', item.user.ip)
					.html("<B>" + item.user.status + "</B><br>" + item.user.ip);
			}

			if (!is_nopoll('usercol3')) {
				$(uid + " td.usercol3").html(item.user.stats.idle + "<br>" + item.user.stats.timeonchannel.toHHMMSS());
			}

			if (!is_nopoll('usercol4')) {
				if (item.user.protoicon.length > 0) {
					if (!$(uid + " td.usercol4 > img").length || $(uid + " td.usercol4 > img").attr('src')!='image?i=IC_' + item.user.protoicon) {
						var protoimage = $('<img class="protoicon" src="image?i=IC_' + item.user.protoicon + '" />');
						protoimage.hide();
						$(uid + " td.usercol4").html(protoimage);
						fadeInSafe(protoimage, 'slow');
					}
				} else {
					$(uid + " td.usercol4").text(item.user.protocol);
				}

				$(uid + " td.usercol4")
					.attr('title', item.user.prototitle)
					.data('sort-value', item.user.protosort);
			}

			// channel icon
			if (!is_nopoll('usercol6')) {
				$(uid + " td.usercol6")
					.attr('title', item.user.lastchanneltitle)
					.data('sort-value', item.user.lastchannelsort);

				if (item.user.lca.length > 0) {
					// if we already have a picon within link
					if ($(uid + " > td.usercol6 > img.usericon").length) {
						// we compare the picon name and switch if different
						var image = $(uid + " > td.usercol6 > img.usericon");
						if (image.attr('src') != 'image?i=IC_' + item.user.lca) {
							// set title of link as tooltip
							image.stop(true, false).hide();
							image.attr('src', 'image?i=IC_' + item.user.lca);
							fadeInSafe(image, 'slow');
							image.attr('alt', item.user.lastchanneltitle);
							image.attr('title', item.user.lastchanneltitle);
						}
					} else {
						// we have no image so we have to create one

						// if we have picon clear text
						$(uid + " > td.usercol6").text('');

						// just to be sure that class of image is set
						$(uid + " > td.usercol6 > img").attr('class', 'usericon');

						var newimage = $('<img class="usericon" src="image?i=IC_' + item.user.lca + '">');
						newimage.hide();
						$(uid + " > td.usercol6").append(newimage);
						fadeInSafe(newimage, 'slow');
						newimage.attr('alt', item.user.lastchanneltitle);
						newimage.attr('title', item.user.lastchanneltitle);
					}
				} else {
					$(uid + " td.usercol6").html(item.user.lastchannel);
				}
			}

			if (!is_nopoll('usercol7')) {
				$(uid + " td.usercol7")
					.text(item.user.stats.cwlastresptimems);
			}
			//usercol8 ???
			if (!is_nopoll('usercol9')) {
				$(uid + " td.usercol9").text(item.user.stats.cwok);
			}
			if (!is_nopoll('usercol10')) {
				$(uid + " td.usercol10").text(item.user.stats.cwnok);
			}
			if (!is_nopoll('usercol11')) {
				$(uid + " td.usercol11").text(item.user.stats.cwignore);
			}
			if (!is_nopoll('usercol12')) {
				$(uid + " td.usercol12").text(item.user.stats.cwtimeout);
			}
			if (!is_nopoll('usercol13')) {
				$(uid + " td.usercol13").text(item.user.stats.cwccyclechecked + ' / ' + item.user.stats.cwcycleok + ' / ' + item.user.stats.cwcyclenok + ' / ' + item.user.stats.cwcycleign);
			}
			if (!is_nopoll('usercol14')) {
				$(uid + " td.usercol14").text(item.user.stats.cwcache);
			}
			if (!is_nopoll('usercol15')) {
				$(uid + " td.usercol15").text(item.user.stats.cwtun);
			}
			if (!is_nopoll('usercol16')) {
				$(uid + " td.usercol16").text(item.user.stats.cwcache);
			}
			if (!is_nopoll('usercol17')) {
				$(uid + " td.usercol17").text(item.user.stats.emmok);
			}
			if (!is_nopoll('usercol18')) {
				$(uid + " td.usercol18").text(item.user.stats.emmnok);
			}
			if (!is_nopoll('usercol19')) {
				$(uid + " td.usercol19").text(item.user.stats.cwrate + item.user.stats.cwrate2);
			}
			if (!is_nopoll('usercol22')) {
				$(uid + " td.usercol22").text(item.user.stats.cascusercomb);
			}
			if (!is_nopoll('usercol21')) {
				$(uid + " td.usercol21").text(item.user.stats.n_requ_m);
			}
			break;

		case 'connected':
			$(uid).attr('class', item.user.classname);

			if (!is_nopoll('usercol1')) {
				if ($(uid + " td.usercol1 > span.span_notifier").length) {
					if(item.user.unotify){
						$(uid + " td.usercol1 > span.span_notifier")
							.text(item.user.unotify);
					}
					else {
						$(uid + " td.usercol1 > span.span_notifier").remove();
					}
				}
				else if(item.user.unotify) {
					$(uid + " td.usercol1")
						.append('<SPAN CLASS="span_notifier">'+ item.user.unotify + '</SPAN>');
				}
			}

			if (!is_nopoll('usercol2')) {
				$(uid + " td.usercol2")
					.attr('title', '')
					.data('sort-value', item.user.ip)
					.html("<B>" + item.user.status + "</B><br>" + item.user.ip);
			}

			if (!is_nopoll('usercol3')) {
				$(uid + " td.usercol3").html(item.user.stats.idle + "<br>" + item.user.stats.timeonchannel.toHHMMSS());
			}

			if (!is_nopoll('usercol4')) {
				if (item.user.protoicon.length > 0) {
					if (!$(uid + " td.usercol4 > img").length || $(uid + " td.usercol4 > img").attr('src')!='image?i=IC_' + item.user.protoicon) {
						var protoimage = $('<img class="protoicon" src="image?i=IC_' + item.user.protoicon + '" />');
						protoimage.hide();
						$(uid + " td.usercol4").html(protoimage);
						fadeInSafe(protoimage, 'slow');
					}
				} else {
					$(uid + " td.usercol4").text(item.user.protocol);
				}
				$(uid + " td.usercol4")
					.attr('title', item.user.prototitle)
					.data('sort-value', item.user.protosort);
			}

			if (!is_nopoll('usercol6')) {
				// channel icon
				$(uid + " td.usercol6")
					.attr('title', item.user.lastchanneltitle)
					.data('sort-value', item.user.lastchannelsort);

				if (item.user.lca.length > 0) {
					var image;
					if ($(uid + " td.usercol6").html().length == 0) {
						image = $('<img class="usericon" src="image?i=IC_' + item.user.lca + '" />');
						image.hide();
						$(uid + " td.usercol6").prepend(image);
						fadeInSafe(image, 'slow');
					} else {
						image = $(uid + " td.usercol6 img.usericon");
						var targetSrc = 'image?i=IC_' + item.user.lca;
						if (image.attr('src') != targetSrc && image.data('target-src') != targetSrc) {
							image.data('target-src', targetSrc).stop(true, false);
							if (isPageHidden()) {
								image.attr('src', targetSrc).removeData('target-src').show();
							} else {
								image.fadeOut('fast', function () {
									image.attr('src', targetSrc).removeData('target-src');
									fadeInSafe(image, 'slow');
								});
							}
							image.attr('alt', item.user.lcb);
							image.attr('title', item.user.lastchanneltitle);
						}
					}
				} else {
					$(uid + " td.usercol6").html(item.user.lastchannel);
				}
			}

			if (!is_nopoll('usercol7')) {
				$(uid + " td.usercol7")
					.text(item.user.stats.cwlastresptimems);
			}
			if (!is_nopoll('usercol19')) {
				$(uid + " td.usercol19").text(item.user.stats.cwrate);
			}
			break;

		default:
			//check the last status
			if ('online,connected'.indexOf($(uid).attr('class')) > (-1)) {
				// last status was online so cleanup offline
				$(uid).attr('class', item.user.classname);
				if (!is_nopoll('usercol1')) {
						$(uid + " td.usercol1 > span.span_notifier").remove();
				}
				if (!is_nopoll('usercol2')) {
					$(uid + " td.usercol2")
						.attr('title', '')
						.html(item.user.status);
				}
				if (!is_nopoll('usercol3')) {
					$(uid + " td.usercol3").text('');
				}
				if (!is_nopoll('usercol4')) {
					$(uid + " td.usercol4")
						.text('')
						.attr('title', '');
					var protoimage = $(uid + " td.usercol4 img.protoicon");
					if (protoimage.length) {
						protoimage.stop(true, false).remove();
					}
				}

				//channelicon
				if (!is_nopoll('usercol6')) {
					$(uid + " td.usercol6")
						.text('')
						.data('sort-value', '');

					var image = $(uid + " td.usercol6 img.usericon");
					if (image.length) {
						image.stop(true, false).remove();
					}
				}
				if (!is_nopoll('usercol7')) {
					$(uid + " td.usercol7")
						.text('');
				}
			}
			break;
		}

		if (!is_nopoll('usercol20')) {
			$(uid + " td.usercol20")
				.attr('title', item.user.expview)
				.text(item.user.expdate);
		}

		if (typeof custompoll == 'function') {
			custompoll(item);
		}

	});

	// update user totals + ECM
	updateTotals(data);

	// update footer
	updateFooter(data);
}

/*
 * Readerpage Functions: Update Page
 */
function updateReaderpage(data) {

	// update reader lines
	$.each(data.ncam.readers, function (i, item) {
		var uid = "#" + item.labelmd5;
		poll_excluded = ($(uid).attr('nopoll') != undefined) ? $(uid).attr('nopoll') : '';

		$(uid).attr('class', item.classname);

		if (!is_nopoll('readercol4')) {
			$(uid + " td.readercol4").text(item.stats.ecmsok + item.stats.ecmsokrel)
				.data('sort-value', item.stats.ecmsok);
		}
		if (!is_nopoll('readercol20')) {
			$(uid + " td.readercol20").text(item.stats.ecmsoklg + item.stats.ecmsoklgrel)
				.data('sort-value', item.stats.ecmsoklg);
		}
		if (!is_nopoll('readercol5')) {
			$(uid + " td.readercol5").text(item.stats.ecmsnok + item.stats.ecmsnokrel)
				.data('sort-value', item.stats.ecmsnok);
		}
		if (!is_nopoll('readercol6')) {
			$(uid + " td.readercol6").text(item.stats.ecmstout + item.stats.ecmstoutrel)
				.data('sort-value', item.stats.ecmstout);
		}
		if (!is_nopoll('readercol7')) {
			$(uid + " td.readercol7").text(item.stats.ecmsfiltered);
		}
		if (!is_nopoll('readercol8')) {
			$(uid + " td.readercol8").text(item.stats.emmerror);
		}
		if (!is_nopoll('readercol9')) {
			$(uid + " td.readercol9").text(item.stats.emmwritten);
		}
		if (!is_nopoll('readercol20')) {
			var $rcol20 = $(uid + " td.readercol20");
			var r20Html = item.status + "<BR>" + item.ip;
			if ($rcol20.data('r20-sig') !== r20Html) {
				$rcol20.html(r20Html).data('r20-sig', r20Html);
			}
		}
		if (!is_nopoll('readercol10')) {
			setTextIfChanged($(uid + " td.readercol10"), item.stats.emmskipped);
		}
		if (!is_nopoll('readercol11')) {
			setTextIfChanged($(uid + " td.readercol11"), item.stats.emmblocked);
		}
		if (!is_nopoll('readercol12')) {
			setTextIfChanged($(uid + " td.readercol12"), item.stats.lbweight);
		}
		if (!is_nopoll('readercol2')) {
			var $rcol2 = $(uid + " td.readercol2");
			if (data.ncam.piconenabled == "1" && item.protoicon) {
				var rProtoSrc = 'image?i=IC_' + item.protoicon;
				var rProtoTitle = 'Protocol ' + item.protocol + ' ' + item.prototitle;
				var $rProtoImg = $rcol2.children('img.protoicon');
				if (!$rProtoImg.length || $rProtoImg.attr('src') !== rProtoSrc) {
					$rcol2.empty().append($('<img>', {
						'class': 'protoicon',
						'title': rProtoTitle,
						'alt': 'IC_' + item.protoicon,
						'src': rProtoSrc
					}));
				} else {
					setAttrIfChanged($rProtoImg, 'title', rProtoTitle);
				}
			} else {
				setTextIfChanged($rcol2, item.protocol);
			}

			$rcol2.data('sort-value', item.protosort);
		}

		if (typeof custompoll == 'function') {
			custompoll(item);
		}
	});

	// update user totals + ECM
	updateTotals(data);

	// update footer
	updateFooter(data);

}

/*
 *	LiveLog Functions: format the debuglevel switcher
 */
function setDebuglevel(debug, maxdebug) {
	var cs_dblevel = parseInt(debug);
	var maxlevel = parseInt(maxdebug);
	if (lastdebuglevel != cs_dblevel) {
		var lvl = 0;
		$("#debugfrom").text(' Switch Debug from ' + cs_dblevel + ' to ');
		for (var i = 0; i < maxlevel; i++) {
			lvl = 1 << i;
			$("#debug" + lvl).attr('sendval', cs_dblevel ^ lvl);
			$("#debug" + lvl).attr('class', (cs_dblevel & lvl) ? 'debugls' : 'debugl');
		}
		lastdebuglevel = cs_dblevel;
	}
}

/*
 * Livelog Functions: get filter color
 */
function getLogColor(text) {

	if (nostorage) {
		return null;
	}

	for (var i = 1; i < MAX_SEARCH_PATTERN + 1; i++) {
		var pattern = localStorage['regex' + i];
		if (!pattern) continue;
		var color = localStorage['color' + i];
		var fcolor = localStorage['fcolor' + i];
		var hidden = localStorage['hidden' + i];
		var beep = localStorage['beep' + i];
		var regex;
		try {
			regex = new RegExp(pattern);
		} catch (e) {
			continue;
		}
		if (regex.exec(text)) {
			return {
				color: color,
				fcolor: fcolor,
				hidden: hidden,
				beep: beep
			}
		};
	}
	return null;
}

/*
 * Livelog Functions: get whitelist state
 */
function isWhitelisted(text) {

	if (nostorage) {
		return 1;
	}

	var numwhite = 0;
	for (var i = 1; i < MAX_SEARCH_PATTERN + 1; i++) {
		numwhite += (parseInt(localStorage['whitelisted' + i], 10) || 0);
	}
	if (numwhite > 0) {
		for (var i = 1; i < MAX_SEARCH_PATTERN + 1; i++) {
			var whitelisted = localStorage['whitelisted' + i];
			var pattern = localStorage['regex' + i];
			if (!pattern || whitelisted != '1') continue;
			var regex;
			try {
				regex = new RegExp(pattern);
			} catch (e) {
				continue;
			}
			if (regex.exec(text)) {
				return 1;
			}
		}
		return 0;
	} else {
		return 1;
	}
}

/*
 * LiveLog Functions: manage the delivered data / loglines
 */
function updateLogpage(data) {

	lockpoll = 1;
	try {
		if (data.ncam.debug) {
			setDebuglevel(data.ncam.debug, data.ncam.maxdebug);
		}
		if (data.ncam.logdisabled) {
			stoppoll = 1;
			$("#livelogdata").append('<li>Log is disabled</li>\n');
		}

		var frag = document.createDocumentFragment();
		var appendedVisible = false;

		$.each(data.ncam.lines, function (i, item) {
			var decodedLine = Base64.decode(item.line);
			if (isWhitelisted(decodedLine)) {
				var newcolor = getLogColor(decodedLine);
				var newline = $('<li>').addClass(decodeFormComponent(item.usr)).html(decodedLine);
				if (newcolor) {
					if (newcolor.hidden != '1') {
						if (newcolor.color && newcolor.color != '') {
							newline.css('background-color', newcolor.color);
						}
						if (newcolor.fcolor && newcolor.fcolor != '') {
							newline.css('color', newcolor.fcolor);
						}
						frag.appendChild(newline[0]);
							appendedVisible = true;
						if (newcolor.beep == 1) {
							beep(50, 1000, 0.2);
						}
					}
				} else {
					frag.appendChild(newline[0]);
						appendedVisible = true;
				}
			}
			parameters = "?lastid=" + item.id;
		});

		if (appendedVisible) {
			var livelogData = document.getElementById("livelogdata");
			if (livelogData) {
				livelogData.appendChild(frag);
			}
		}

		var len = $("#livelogdata li").length;
		if (len > maxloglines) {
			$("#livelogdata li").slice(0, len - maxloglines).remove();
		}

		if (appendedVisible) {
			if (isPageHidden()) {
				livelogScrollPending = true;
			} else if ($("#livelog:hover").length) {
				$('#livelog').stop(true);
			} else {
				$("#livelog").scrollTop($("#livelog").prop("scrollHeight"));
				livelogScrollPending = false;
			}
		}

		// update footer
		updateFooter(data);
	} finally {
		lockpoll = 0;
	}
}

/*
 * Statuspage Functions: JQuery Extensions
 */
$.fn.toHtmlString = function () {
	return $('<td></td>').html($(this).clone()).html();
};

/*
 *	Statuspage Functions: Generate a Bar for Barchart
 */
function generateBar(value) {
	var bar = $('<div class="bar"/>');
	var maxheight = 75; //$( "#graph" ).height() -15;
	var numval = parseInt(value);
	numval = Math.floor(numval / 30);
	if (numval >= maxheight) {
		bar.css('background-color', '#FF0000');
		numval = maxheight;
	}
	bar.css('height', numval + 'px');
	return bar;
}

/*
 *	Statuspage Functions: Add/Remove Subheadline
 */
function addremoveSubheadline(remove, data, container, subheadline, type) {

	if (remove == 1 && $("#" + subheadline).length) {
		$("#" + subheadline)
			.stop(true, false)
			.remove();
		$(".status tbody:empty").hide();
	}

	if (remove == 0 && !$("#" + subheadline).length) {
		$(container).removeAttr('style');
		var strheadline = '<TR id="' + subheadline + '"><TD CLASS="subheadline" COLSPAN="12">';
		if (type == 'c') {
			if (data.ncam.status.ucac != '') { //hide idle clients
				strheadline += '<P id="chead">Clients <span id="ucs">' + data.ncam.status.ucs + '</span>/<span id="uca">' + data.ncam.status.uca + '</span> (<span id="ucac">' + data.ncam.status.ucac + '</span> with ECM within last <span id="cfgh">' + data.ncam.status.cfgh + '</span> seconds)</P>'
			} else {
				strheadline += '<P id="chead">Clients <span id="ucs">' + data.ncam.status.ucs + '</span>/<span id="uca">' + data.ncam.status.uca + '</span></P>'
			}
			strheadline += '<DIV><input type="button" onclick="window.location.href = \'status.html?hideidle=5\';" value="Show Hidden" title="Show Hidden User">';
			strheadline += '<input type="button" onclick="window.location.href = \'status.html?hideidle=0\';" value="Show Idle" title="Show Idle User">';
			strheadline += '<input type="button" onclick="window.location.href = \'status.html?hideidle=1\';" value="Hide Idle" title="Hide Idle User">';
		} else if (type == 'm') {
			strheadline += '<P id="shead">Server <span id="scs">' + data.ncam.status.scs + '</span>/<span id="sca">' + data.ncam.status.sca + '</span> & Monitors <span id="mcs">' + data.ncam.status.mcs + '</span>/<span id="mca">' + data.ncam.status.mca + '</span></P>'
			strheadline += '<DIV><input type="button" onclick="window.location.href = \'status.html?hideidle=2\';" value="Show Hidden" title="Show Hidden Server & Monitors">';
		}
		strheadline += '</DIV></TD></TR>';
		var headline = $(strheadline);
		headline.hide();
		$(container).append(headline);
		fadeInSafe(headline, 'slow');
	}
}

/*
 *	Statuspage Functions: Update Totals cacheEx
 */
function updateCacheextotals(data) {
	$("#total_cachexpush").text(data.ncam.totals.total_cachexpush);
	$("#total_cachexgot").text(data.ncam.totals.total_cachexgot);
	$("#total_cachexhit").text(data.ncam.totals.total_cachexhit);
	$("#rel_cachexhit").text(data.ncam.totals.rel_cachexhit);
	$("#total_cachesize").text(data.ncam.totals.total_cachesize);
	$("#total_cachesize_lg").text(data.ncam.totals.total_cachesize_lg);
}

/*
 *	Statuspage Functions: Update Totals User + Totals Reader + ECM + EMM
 */
function updateTotals(data) {
	$("#total_users").text(data.ncam.totals.total_users);
	$("#total_active").text(data.ncam.totals.total_active);
	$("#total_connected").text(data.ncam.totals.total_connected);
	$("#total_online").text(data.ncam.totals.total_online);
	$("#total_disabled").text(data.ncam.totals.total_disabled);
	$("#total_expired").text(data.ncam.totals.total_expired);
	$("#total_readers").text(data.ncam.totals.total_readers);
	$("#total_active_readers").text(data.ncam.totals.total_active_readers);
	$("#total_connected_readers").text(data.ncam.totals.total_connected_readers);
	$("#total_disabled_readers").text(data.ncam.totals.total_disabled_readers);
	$("#total_cwok").text(data.ncam.totals.total_cwok);
	$("#total_cwok_readers").text(data.ncam.totals.total_cwok_readers);
	$("#rel_cwok").text(data.ncam.totals.rel_cwok);
	$("#rel_cwok_readers").text(data.ncam.totals.rel_cwok_readers);
	$("#total_cwcache").text(data.ncam.totals.total_cwcache);
	$("#rel_cwcache").text(data.ncam.totals.rel_cwcache);
	$("#total_cwnok").text(data.ncam.totals.total_cwnok);
	$("#total_cwnok_readers").text(data.ncam.totals.total_cwnok_readers);
	$("#rel_cwnok").text(data.ncam.totals.rel_cwnok);
	$("#rel_cwnok_readers").text(data.ncam.totals.rel_cwnok_readers);
	$("#total_cwtout").text(data.ncam.totals.total_cwtout);
	$("#total_cwtout_readers").text(data.ncam.totals.total_cwtout_readers);
	$("#rel_cwtout").text(data.ncam.totals.rel_cwtout);
	$("#rel_cwtout_readers").text(data.ncam.totals.rel_cwtout_readers);
	$("#total_cwign").text(data.ncam.totals.total_cwign);
	//$( "#rel_cwign" ).text( data.ncam.totals.rel_cwign );
	$("#total_ecm_min").text(data.ncam.totals.total_ecm_min);
	$("#total_cw").text(data.ncam.totals.total_cw);
	$("#total_cwpos").text(data.ncam.totals.total_cwpos);
	$("#total_cwpos_readers").text(data.ncam.totals.total_cwpos_readers);
	$("#rel_cwpos").text(data.ncam.totals.rel_cwpos);
	$("#rel_cwpos_readers").text(data.ncam.totals.rel_cwpos_readers);
	$("#total_cwneg").text(data.ncam.totals.total_cwneg);
	$("#total_cwneg_readers").text(data.ncam.totals.total_cwneg_readers);
	$("#rel_cwneg").text(data.ncam.totals.rel_cwneg);
	$("#rel_cwneg_readers").text(data.ncam.totals.rel_cwneg_readers);
	$("#total_emok").text(data.ncam.totals.total_emok);
	$("#rel_emok").text(data.ncam.totals.rel_emok);
	$("#total_emnok").text(data.ncam.totals.total_emnok);
	$("#rel_emnok").text(data.ncam.totals.rel_emnok);
	$("#total_em").text(data.ncam.totals.total_em);
	$("#total_elenr").text(data.ncam.totals.total_elenr);
	$("#total_eheadr").text(data.ncam.totals.total_eheadr);
	$("#total_emmerroruk_readers").text(data.ncam.totals.total_emmerroruk_readers);
	$("#total_emmerrorg_readers").text(data.ncam.totals.total_emmerrorg_readers);
	$("#total_emmerrors_readers").text(data.ncam.totals.total_emmerrors_readers);
	$("#total_emmerroruq_readers").text(data.ncam.totals.total_emmerroruq_readers);
	$("#total_emmwrittenuk_readers").text(data.ncam.totals.total_emmwrittenuk_readers);
	$("#total_emmwritteng_readers").text(data.ncam.totals.total_emmwritteng_readers);
	$("#total_emmwrittens_readers").text(data.ncam.totals.total_emmwrittens_readers);
	$("#total_emmwrittenuq_readers").text(data.ncam.totals.total_emmwrittenuq_readers);
	$("#total_emmskippeduk_readers").text(data.ncam.totals.total_emmskippeduk_readers);
	$("#total_emmskippedg_readers").text(data.ncam.totals.total_emmskippedg_readers);
	$("#total_emmskippeds_readers").text(data.ncam.totals.total_emmskippeds_readers);
	$("#total_emmskippeduq_readers").text(data.ncam.totals.total_emmskippeduq_readers);
	$("#total_emmblockeduk_readers").text(data.ncam.totals.total_emmblockeduk_readers);
	$("#total_emmblockedg_readers").text(data.ncam.totals.total_emmblockedg_readers);
	$("#total_emmblockeds_readers").text(data.ncam.totals.total_emmblockeds_readers);
	$("#total_emmblockeduq_readers").text(data.ncam.totals.total_emmblockeduq_readers);
	$("#total_sum_all_readers_ecm").text(data.ncam.totals.total_sum_all_readers_ecm);
	$("#total_sum_all_readers_emm").text(data.ncam.totals.total_sum_all_readers_emm);
}

/*
 *	Statuspage Functions: Update Totals Sysinfo
 */
var first_run = 1;

function updateSysinfo(data) {
	$("#mem_cur_total").text(data.ncam.sysinfo.mem_cur_total);
	$("#mem_cur_free").text(data.ncam.sysinfo.mem_cur_free);
	$("#mem_cur_used").text(data.ncam.sysinfo.mem_cur_used);
	$("#mem_cur_buff").text(data.ncam.sysinfo.mem_cur_buff);
	$("#mem_cur_cached").text(data.ncam.sysinfo.mem_cur_cached);
	setAttrIfChanged($("#mem_cur_freem"), 'title', 'max Free: ' + data.ncam.sysinfo.mem_cur_freem + ' \n(incl. Buffer & Cached)');
	$("#mem_cur_totalsw").text(data.ncam.sysinfo.mem_cur_totalsw);
	$("#mem_cur_freesw").text(data.ncam.sysinfo.mem_cur_freesw);
	$("#mem_cur_usedsw").text(data.ncam.sysinfo.mem_cur_usedsw);
	$("#mem_cur_shared").text(data.ncam.sysinfo.mem_cur_shared);
	$("#ncam_vmsize").text(data.ncam.sysinfo.ncam_vmsize);
	$("#ncam_rsssize").text(data.ncam.sysinfo.ncam_rsssize);
	$("#server_procs").text(data.ncam.sysinfo.server_procs);
	$("#cpu_load_0").text(data.ncam.sysinfo.cpu_load_0);
	$("#cpu_load_1").text(data.ncam.sysinfo.cpu_load_1);
	$("#cpu_load_2").text(data.ncam.sysinfo.cpu_load_2);
	if (!first_run) {
		$("#ncam_refresh").text(data.ncam.sysinfo.ncam_refresh);
		$("#ncam_cpu_user").text(data.ncam.sysinfo.ncam_cpu_user);
		$("#ncam_cpu_sys").text(data.ncam.sysinfo.ncam_cpu_sys);
		$("#ncam_cpu_sum").text(data.ncam.sysinfo.ncam_cpu_sum);
	}
	first_run = 0;
}

/*
 *	Statuspage Functions: Update Page
 */
function updateStatuspage(data) {

	var updatedclients = {};
	var showOnlineIdle = ($("#onlineidle").text() != 'Login*');
	// update status lines
	$.each(data.ncam.status.client, function (i, item) {
		var newrow;

		//add ID's for type c and m to list of existing elements. We need this to delete all not longer existing
		updatedclients[item.thid] = true;

		var uid = "#" + item.thid;
		var $row = $(uid);
		poll_excluded = ($row.attr('nopoll') != undefined) ? $row.attr('nopoll') : '';

		if (!$row.length && 'rpcxm'.indexOf(item.type) > (-1)) {
			//build new row
			var rowcontent = '<TR ID="' + item.thid + '"><TD CLASS="statuscol0"/><TD CLASS="statuscol1"/><TD CLASS="statuscol4"/>';
			rowcontent += '<TD CLASS="statuscol5"/><TD CLASS="statuscol7"/><TD CLASS="statuscol8"/><TD CLASS="statuscol9"/>';
			rowcontent += '<TD CLASS="statuscol12"/><TD CLASS="statuscol13"/><TD CLASS="statuscol14"/><TD CLASS="statuscol15"/>';
			rowcontent += '<TD CLASS="statuscol16"/></TR>';
			newrow = $(rowcontent);
			newrow.hide();
			// if we have no clients we have to add the headline first

			// append new clientrow to table
			var container = '';
			if ('hms'.indexOf(item.type) > (-1)) {
				container = '#tbodys';
				if (item.type == 'm') {
					if (!$("#Serverheadline").length) {
						addremoveSubheadline(0, data, container, "Serverheadline", item.type);
					} else if (!$("#mca").length) {
						$("#shead").append(' & Monitors <span id="mcs">' + data.ncam.status.mcs + '</span>/<span id="mca">' + data.ncam.status.mca + '</span>');
					}
				}
			} else if ('px'.indexOf(item.type) > (-1)) {
				container = '#tbodyp';
			} else {
				container = '#tbody' + item.type;
				if (!$("#Userheadline").length && item.type == 'c') {
					addremoveSubheadline(0, data, container, "Userheadline", item.type);
				}
			}
			$(container).append(newrow);

			var name1, name2, name3, killHref, kill2, kill3, edit1;
			switch (item.type) {
			case 'c':
			case 'm':
				name1 = 'User';
				name2 = item.name_enc;
				killHref = 'status.html?action=kill&threadid=' + item.thid.substring(3, item.thid.length);
				kill2 = 'Kill';
				kill3 = 'ICKIL';
				edit1 = 'user_edit.html?user=';
				break;
			case 'r':
			case 'p':
			case 'x':
				name1 = (item.type == 'r') ? 'Reader' : 'Proxy';
				name2 = item.rname_enc;
				killHref = 'status.html?action=restart&label=' + name2;
				kill2 = 'Restart';
				kill3 = 'ICRES';
				edit1 = 'readerconfig.html?label=';
				break;
			}
			name3 = decodeFormComponent(name2);
			var descText = item.desc ? '\n' + item.desc.replace('&#13;', '') : '';

			if (!is_nopoll('statuscol0')) {
				$(uid + " > td.statuscol0").append(
					$('<a>', {
						title: 'Hide ' + name1 + ': ' + name3 + descText,
						href: 'status.html?hide=' + item.thid.substring(3, item.thid.length)
					}).append($('<img>', {
						'class': 'icon',
						alt: 'Hide',
						src: 'image?i=ICHID'
					}))
				);
			}

			if (!is_nopoll('statuscol1')) {
				$(uid + " > td.statuscol1").append(
					$('<a>', {
						title: kill2 + ' ' + name1 + ': ' + name3 + descText,
						href: killHref
					}).append($('<img>', {
						'class': 'icon',
						alt: kill2,
						src: 'image?i=' + kill3
					}))
				);
			}

			if (!is_nopoll('statuscol4')) {
				if (data.ncam.piconenabled == "1" && !item.upicmissing) {
					$(uid + " > td.statuscol4").append(
						$('<a>', {
							href: edit1 + name2
						}).append($('<img>', {
							'class': 'statususericon',
							title: 'Edit ' + name1 + ': ' + name3 + descText,
							src: 'image?i=IC_' + name2
						}))
					);
				} else {
					$(uid + " > td.statuscol4").append(
						$('<a>', {
							href: edit1 + name2,
							title: 'Edit ' + name1 + ': ' + name3 + descText + '\n' + item.upicmissing
						}).text(name3)
					);
				}
			}

			if (!is_nopoll('statuscol13')) {
				$(uid + " > td.statuscol13").append($('<a>', {
					href: 'files.html?file=' + data.ncam.srvidfile,
					title: (item.request.chname || '') + (item.request.chprovider || '')
				}));
			}

			if (!is_nopoll('statuscol9')) {
				if (data.ncam.piconenabled == "1" && item.protoicon) {
					$(uid + " > td.statuscol9").append($('<img>', {
						'class': 'protoicon',
						'title': 'Protocol ' + item.protocol + ' ' + item.protocolext,
						'alt': 'IC_' + item.protoicon,
						'src': 'image?i=IC_' + item.protoicon
					}));

				} else {
					$(uid + " > td.statuscol9").attr('title', item.protocolext).text(item.protocol);
				}
			}
		}

		$row = newrow || $(uid);
		if ($row.data('removing')) {
			$row.stop(true, false).removeData('removing').removeAttr('style');
		} else if (!newrow && $row.attr('style')) {
			$row.removeAttr('style');
		}
		setAttrIfChanged($row, 'class', item.type);
		$row.data('ecmhistory', item.request.ecmhistory);

		// fix for anonymous newcamd-clients
		var $cell4 = $row.children("td.statuscol4");
		if ($cell4.text().match('anonymous')) {
			if (!is_nopoll('statuscol9')) {
				var $anonCell9 = $row.children("td.statuscol9");
				if (data.ncam.piconenabled == "1" && item.protoicon) {
					$anonCell9.empty().append($('<img>', {
						'class': 'protoicon',
						'title': 'Protocol ' + item.protocol + ' ' + item.protocolext,
						'alt': 'IC_' + item.protoicon,
						'src': 'image?i=IC_' + item.protoicon
					}));
				} else {
					setAttrIfChanged($anonCell9, 'title', item.protocolext);
					setTextIfChanged($anonCell9, item.protocol);
				}
			}

			if (!is_nopoll('statuscol4')) {
				var anonName = decodeFormComponent(item.name_enc);
				if (data.ncam.piconenabled == "1" && !item.upicmissing) {
					$cell4.empty().append(
						$('<a>', {
							href: 'user_edit.html?user=' + item.name_enc
						}).append($('<img>', {
							'class': 'statususericon',
							title: 'Edit User: ' + anonName + item.desc,
							src: 'image?i=IC_' + item.name_enc
						}))
					);
				} else {
					$cell4.empty().append(
						$('<a>', {
							href: 'user_edit.html?user=' + item.name_enc,
							title: 'Edit User: ' + anonName + item.desc + item.upicmissing
						}).text(anonName)
					);
				}
			}
		}

		if (!is_nopoll('statuscol5')) {
			var $cell5 = $row.children("td.statuscol5");
			var auSig = item.au + '|' + (item.aufmt || '');
			if ($cell5.data('au-sig') !== auSig) {
				if (item.au === '0') {
					setTextIfChanged($cell5, 'OFF');
					setAttrIfChanged($cell5, 'class', 'statuscol5 statuscol5OFF');
				} else {
					var auLabel = (item.au === '-1') ? 'ON' : 'ACTIVE';
					var auClass = (item.au === '-1') ? 'statuscol5 statuscol5ON' : 'statuscol5 statuscol5ACTIVE';
					var $auSpan = $('<span>');
					var auLines = (item.aufmt || '').split(/\r?\n|<br\s*\/?>/i);
					for (var ai = 0; ai < auLines.length; ai++) {
						if (auLines[ai] === '' && ai === auLines.length - 1 && auLines.length > 1) {
							continue;
						}
						if (ai > 0) {
							$auSpan.append($('<br>'));
						}
						$auSpan.append(document.createTextNode(auLines[ai]));
					}
					$cell5.empty().append(
						$('<a class="tooltip" href="#">').text(auLabel).append($auSpan)
					);
					setAttrIfChanged($cell5, 'class', auClass);
				}
				$cell5.data('au-sig', auSig);
			}
		}

		if (!is_nopoll('statuscol4')) {
			var titleEnc = (item.type == 'c' || item.type == 'm') ? item.name_enc : item.rname_enc;
			setAttrIfChanged($cell4, 'title', decodeFormComponent(titleEnc) + (item.desc ? '\n' + item.desc.replace('&#13;', '') : ''));
		}
		if (!is_nopoll('statuscol7')) {
			setTextIfChanged($row.children("td.statuscol7"), item.connection.ip);
		}
		if (!is_nopoll('statuscol8')) {
			setTextIfChanged($row.children("td.statuscol8"), item.connection.port);
		}
		if (!is_nopoll('statuscol9')) {
			setAttrIfChanged($row.children("td.statuscol9"), 'title', item.protocolext);
		}
		if (!is_nopoll('statuscol12')) {
			setTextIfChanged($row.children("td.statuscol12"), item.request.srvid + ':' + item.request.caid + '@' + item.request.provid);
		}

			if (!is_nopoll('statuscol13')) {
				var $cell13 = $row.children("td.statuscol13");
				var chSig = (data.ncam.piconenabled || '') + '|' + (data.ncam.srvidfile || '') + '|' + (item.request.srvid || '') + '|' + (item.request.picon || '') + '|' + (item.request.chname || '') + '|' + (item.request.chprovider || '');
				if ($cell13.data('ch-sig') !== chSig) {
					var newimage;

					if (data.ncam.piconenabled == '1' && item.request.srvid != '0000' && item.request.picon) {

					// if we already have a picon within link
					var image = $cell13.find("> a > img.statususericon");
						if (image.length) {
							// we compare the picon name and switch if different
							if (image.attr('src') != 'image?i=IC_' + item.request.picon) {
								// set title of link as tooltip
								$cell13.children("a").attr('title', item.request.chname + item.request.chprovider);
								image.stop(true, false).hide();
								image.attr('src', 'image?i=IC_' + item.request.picon);
								fadeInSafe(image, 'slow');
							}
						} else {
							// we have no image so we have to create one

							// if we have picon clear text
							$cell13.text('');

							// if we have no link we create one
							if (!$cell13.children("a").length) {
								$cell13.append($('<a>', {
									href: 'files.html?file=' + data.ncam.srvidfile
								}));
							}
							// set title of link as tooltip
							$cell13.children("a").attr('title', item.request.chname + item.request.chprovider);

							// just to be sure that class of image is set
							$cell13.find("> a > img").attr('class', 'statususericon');

							newimage = $('<img>', {
								'class': 'statususericon',
								src: 'image?i=IC_' + item.request.picon
							});

							newimage.hide();
							$cell13.children("a").append(newimage);
							fadeInSafe(newimage, 'slow');
					}

				} else {
						// picon is not delivered in JSON - we set the text of column
						if (item.request.chname && item.request.srvid != '0000') {
							var chText = (item.request.chname || '') + (item.request.chprovider || '');
							var chLink = $('<a>', {
								href: 'files.html?file=' + data.ncam.srvidfile,
								title: chText
							}).text(chText);
							$cell13.empty().append(chLink);
						} else {
							$cell13.empty();
						}
					}
					$cell13.data('ch-sig', chSig);
				}
			}

			if (!is_nopoll('statuscol14')) {
				var $cell14 = $row.children("td.statuscol14");
				if ('hms'.indexOf(item.type) > (-1)) {
					setTextIfChanged($cell14, '');
				} else {
					var value = item.type == 'c' ? (item.request.answered ? item.request.answered + ' (' + item.request.msvalue + ' ms)' : '') : item.request.lbvalue;
					if (data.ncam.lbdefined) {
						var label = item.rname_enc.replace('+%28cache%29', '');
						var name = item.type == 'c' ? item.request.answered.replace(' (cache)', '') : decodeFormComponent(label);
						var $a14 = $cell14.children("a");
						var href14 = 'readerstats.html?label=' + label + '&show=0';
						var title14 = 'Show statistics for: ' + name;
						if (!$a14.length) {
							$a14 = $('<a>', {
								href: href14,
								title: title14
							});
							$cell14.empty().append($a14);
						} else {
							setAttrIfChanged($a14, 'href', href14);
							setAttrIfChanged($a14, 'title', title14);
						}
						setTextIfChanged($a14, value);
					} else {
						setTextIfChanged($cell14, value);
					}
				}
			}

			if (!is_nopoll('statuscol15')) {
				var $cell15 = $row.children("td.statuscol15");
				var col15Html, col15Title;
				if (showOnlineIdle) {
					col15Html = item.times.online.toHHMMSS() + '<br>' + item.times.idle.toHHMMSS();
					col15Title = 'Login: ' + item.times.loginfmt;
				} else {
					var loginParts = item.times.loginfmt.split(/\s+/);
					col15Html = loginParts.length > 1 ? loginParts[0] + '<br>' + loginParts[1] : item.times.loginfmt;
					col15Title = 'Online: ' + item.times.online.toHHMMSS() + '\nIDLE: ' + item.times.idle.toHHMMSS();
				}
				if ($cell15.data('t-sig') !== col15Html) {
					$cell15.html(col15Html).data('t-sig', col15Html);
				}
				setAttrIfChanged($cell15, 'title', col15Title);
			}

			if (!is_nopoll('statuscol16')) {
				var $cell16 = $row.children("td.statuscol16");
				var s16Sig = item.type + '|' + item.connection.status + '|' + item.protocol + '|' + item.rname_enc + '|' + JSON.stringify(item.connection.entitlements || []);
				if ($cell16.data('s16-sig') !== s16Sig) {
				var gboxExistingLink = null;
				if (item.type == 'p' && item.protocol.indexOf('gbox') > -1) {
					var $existingAnchor = $cell16.children('a').first();
					if ($existingAnchor.length) {
						gboxExistingLink = $existingAnchor.clone();
					}
				}

				$cell16.empty().append(document.createTextNode(item.connection.status));

				switch (item.type) {
				case 'r':
					// entitlement for native cards
					var activeentitlements = item.connection.entitlements.length;
					$cell16.append($('<br>'));
					if (activeentitlements > 0) {
						var $rSpan = $('<span>');
						$.each(item.connection.entitlements, function (idx, obj) {
							if (idx > 0) $rSpan.append($('<br>'), $('<br>'));
							$rSpan.append(document.createTextNode(obj.caid + ':' + obj.provid), $('<br>'), document.createTextNode(obj.exp));
						});
						$cell16.append(
							$('<a>', {
								href: 'entitlements.html?label=' + item.rname_enc + '&hideexpired=1',
								'class': 'tooltip'
							}).text('(' + activeentitlements + ' entitlement' + ((activeentitlements != 1) ? 's)' : ')')).append($rSpan)
						);
					} else {
						$cell16.append(
							$('<a>', {
								href: 'entitlements.html?label=' + item.rname_enc + '&hideexpired=1',
								'class': 'tooltip1'
							}).text('(no entitlements)').append($('<span>').text('No active entitlements found'))
						);
					}
					break;

				case 'p':
					if (item.connection.entitlements.length > 0 && item.protocol.indexOf('cccam') > -1) {
						// cccam
						var entobj = item.connection.entitlements[0];
						var $pSpan = $('<span>')
							.append(document.createTextNode('card_count=' + entobj.cccount), $('<br>'))
							.append(document.createTextNode('hop1=' + entobj.ccchop1), $('<br>'))
							.append(document.createTextNode('hop2=' + entobj.ccchop2), $('<br>'))
							.append(document.createTextNode('hopx=' + entobj.ccchopx), $('<br>'))
							.append(document.createTextNode('currenthops=' + entobj.ccccurr), $('<br>'), $('<br>'))
							.append(document.createTextNode('reshare0=' + entobj.cccres0), $('<br>'))
							.append(document.createTextNode('reshare1=' + entobj.cccres1), $('<br>'))
							.append(document.createTextNode('reshare2=' + entobj.cccres2), $('<br>'))
							.append(document.createTextNode('resharex=' + entobj.cccresx));
						$cell16.append(
							$('<br>'),
							$('<a>', {
								href: 'entitlements.html?label=' + item.rname_enc,
								'class': 'tooltip' + entobj.cccreshare
							}).text('(' + entobj.locals + ' of ' + entobj.cccount + ' card' + (entobj.cccount > 1 ? 's' : '') + ')').append($pSpan)
						);
					}
					if (gboxExistingLink) {
						$cell16.append($('<br>'), gboxExistingLink);
					}
					break;
				}
				setAttrIfChanged($cell16, 'class', 'statuscol16 statuscol16' + item.connection.status);
				$cell16.data('s16-sig', s16Sig);
			}
		}

		if (newrow) {
			fadeInSafe(newrow, "slow");
		}

		if (typeof custompoll == 'function') {
			custompoll(item);
		}

	});

	//remove non existing elements
	$("tr.c, tr.m, tr.r, tr.p, tr.h, tr.x").each(function () {
		var rowId = $(this).attr('id');
		if (!updatedclients[rowId]) {
			fadeOutAndRemove($(this), 'slow');
		}
	});

	// if we have no clients left we remove the headline
	if (!$("tr.c").length && data.ncam.status.uca == '0') {
		addremoveSubheadline(1, '', '', "Userheadline", 'c');
	}
	// if we have no servers/monitors left we remove the headline
	if (!$("tr.m").length && data.ncam.status.mca == '0') {
		if ($("#mca").length) {
			$("#shead").replaceWith('<P id="shead">Server <span id="scs">' + data.ncam.status.scs + '</span>/<span id="sca">' + data.ncam.status.sca + '</span></P>');
		}
		if (!$("tr.s").length && !$("tr.h").length && data.ncam.status.sch == '0') {
			addremoveSubheadline(1, '', '', "Serverheadline", 'm');
		}
	}

	//update client-headline
	if (data.ncam.status.uca != '0') {
		if (!$("#Userheadline").length) {
			addremoveSubheadline(0, data, "#tbodyc", "Userheadline", "c");
		} else {
			$("#ucs").text(data.ncam.status.ucs);
			$("#uca").text(data.ncam.status.uca);
			if (data.ncam.status.ucac != '0') $("#ucac").text(data.ncam.status.ucac);
		}
	}
	//update server/monitor-headline
	if (data.ncam.status.mca != '0' && $("#mcs").length) {
		$("#mcs").text(data.ncam.status.mcs);
		$("#mca").text(data.ncam.status.mca);
	}

	//update reader-headline
	if(data.ncam.status.rco != '0') {
		var rcon = (data.ncam.status.rca - data.ncam.status.rco);
		if($("#rco").length) {
			$("#rcc").text(data.ncam.status.rcc);
			$("#rca").text(data.ncam.status.rca);
			$("#rco").text(rcon);
		} else {
			$("#rhead").html('Readers <span id="rcc">' + data.ncam.status.rcc + '</span>/<span id="rca">' + data.ncam.status.rca + '</span> (<span id="rco">' + rcon + '</span> of ' + data.ncam.status.rca + ' CARDOK)');
		}
	} else if($("#rco").length) {
		$("#rhead").html('Readers <span id="rcc">' + data.ncam.status.rcc + '</span>/<span id="rca">' + data.ncam.status.rca + '</span>');
	} else {
		$("#rcc").text(data.ncam.status.rcc);
		$("#rca").text(data.ncam.status.rca);
	}

	//update proxy-headline
	if(data.ncam.status.pco != '0') {
		var pcon = (data.ncam.status.pca - data.ncam.status.pco);
		if($("#pco").length) {
			$("#pcc").text(data.ncam.status.pcc);
			$("#pca").text(data.ncam.status.pca);
			$("#pco").text(pcon);
		} else {
			$("#phead").html('Proxies <span id="pcc">' + data.ncam.status.pcc + '</span>/<span id="pca">' + data.ncam.status.pca + '</span> (<span id="pco">' + pcon + '</span> of ' + data.ncam.status.pca + ' online)');
		}
	} else if($("#pco").length) {
		$("#phead").html('Proxies <span id="pcc">' + data.ncam.status.pcc + '</span>/<span id="pca">' + data.ncam.status.pca + '</span>');
	} else {
		$("#pcc").text(data.ncam.status.pcc);
		$("#pca").text(data.ncam.status.pca);
	}

	// update footer
	updateFooter(data);

	// sysinfos
	if ($("#mem_cur_total").length) updateSysinfo(data);

	// user + ecm totals
	if ($("#total_users").length) updateTotals(data);

	// cachex
	if ($("#total_cachexpush").length) updateCacheextotals(data);

}


/*
 * Cacheexpage Functions: Update Page
 */
function updateCacheexpage(data) {
	updateCacheextotals(data);
}

/*
 *	General fork into page refresh functions
 */
var heartbeatTimer = null;

function updatePage(data) {

	// show heartbeat
	var $pi = $("input.pintervall");
	if ($pi.length) {
		if (typeof $pi.data('orig-bg') === 'undefined') {
			$pi.data('orig-bg', $pi.css("background-color"));
		}
		$pi.css("background-color", $("#picolor").css("background-color"));
	}

	switch (page) {
	case 'status':
		updateStatuspage(data);
		break;
	case 'user':
		updateUserpage(data);
		break;
	case 'reader':
		updateReaderpage(data);
		break;
	case 'livelog':
		updateLogpage(data);
		break;
	case 'cacheex':
		updateCacheexpage(data);
		break;
	default:
		break;
	}

	// hide heartbeat
	if ($pi.length) {
		if (heartbeatTimer) clearTimeout(heartbeatTimer);
		heartbeatTimer = setTimeout(function () {
			$pi.css("background-color", $pi.data('orig-bg'));
		}, 300);
	}

	if (typeof afterpoll == 'function') {
		afterpoll();
	}
}

function setPollerr(error) {
	var $err = $("#pollerr");
	if (error) {
		if (!$err.length) {
			$("body").append('<div id="pollerr" style="position:fixed;top:5px;left:5px;z-index:9999;background-color:red;color:yellow;padding:2px 6px;">POLLERR</div>');
		} else if ($err.data('removing')) {
			$err.stop(true, false).removeData('removing').show();
		}
	} else if ($err.length) {
		fadeOutAndRemove($err, 'slow');
	}
}

/*
 * General Polling
 */
var lockpoll = 0;
var timer_ID;
var pollXhr = null;
var pollXhrIsAction = false;
var pollPausedByVisibility = false;
var livelogScrollPending = false;

function canAutoPoll() {
	if (typeof page === 'undefined' || typeof pollrefresh === 'undefined') return false;
	if (typeof stoppoll !== 'undefined' && stoppoll) return false;
	if (page === 'livelog') return true;
	return !!(parseInt(pollrefresh, 10) > 0 && !(typeof polling !== 'undefined' && polling));
}

function shouldPausePollingWhenHidden() {
	if (!isPageHidden()) return false;
	if (typeof page !== 'undefined' && page === 'livelog') {
		return false;
	}
	return true;
}

function scheduleNextPoll(delay) {
	clearTimeout(timer_ID);
	if (!canAutoPoll()) {
		pollPausedByVisibility = false;
		return;
	}
	if (shouldPausePollingWhenHidden()) {
		pollPausedByVisibility = true;
		return;
	}
	pollPausedByVisibility = false;
	timer_ID = setTimeout(waitForMsg, delay);
}

function waitForMsg(extraParams, onActionSuccess) {

	if (typeof pollrefresh == 'undefined') return;

	var isExplicitAction = (typeof extraParams === 'string' && extraParams.length > 0);
	if (!isExplicitAction) {
		if (!canAutoPoll()) {
			clearTimeout(timer_ID);
			pollPausedByVisibility = false;
			return;
		}
		if (shouldPausePollingWhenHidden()) {
			clearTimeout(timer_ID);
			pollPausedByVisibility = true;
			return;
		}
		if (lockpoll > 0) {
			/* assumed that previous poll is not finnished yet we not
			call new data and just set the next intervall */
			scheduleNextPoll(pollintervall);
			return;
		}
		if (pollXhr && pollXhr.readyState !== 4) {
			return;
		}
	} else if (pollXhr && pollXhr.readyState !== 4 && !pollXhrIsAction) {
		pollXhr.abort();
		pollXhr = null;
	}

	clearTimeout(timer_ID);
	pollPausedByVisibility = false;

	var xhr = $.ajax({
		type: "GET",
		url: jsonurl + parameters + (isExplicitAction ? extraParams : ''),
		dataType: "JSON",
		async: true,
		cache: false,
		timeout: 30000,
		success: function (data) {
			setPollerr(0);
			if (typeof onActionSuccess === 'function') {
				onActionSuccess(data);
			}
			if (!canAutoPoll()) return;
			updatePage(data);
			scheduleNextPoll(pollintervall);
		},
		error: function (XMLHttpRequest, textStatus, errorThrown) {
			if (textStatus === 'abort') return;
			scheduleNextPoll(15000);
			setPollerr(1);
		},
		complete: function () {
			if (pollXhr === xhr) {
				pollXhr = null;
				pollXhrIsAction = false;
			}
		}
	});
	pollXhr = xhr;
	pollXhrIsAction = isExplicitAction;
}

if (typeof document !== 'undefined' && document.addEventListener) {
	document.addEventListener('visibilitychange', function () {
		if (!isPageHidden() && typeof page !== 'undefined' && page === 'livelog' && livelogScrollPending) {
			livelogScrollPending = false;
			if (!$("#livelog:hover").length) {
				$("#livelog").scrollTop($("#livelog").prop("scrollHeight"));
			}
		}
		if (shouldPausePollingWhenHidden()) {
			if (canAutoPoll()) {
				clearTimeout(timer_ID);
				pollPausedByVisibility = true;
			}
		} else if (!isPageHidden() && pollPausedByVisibility) {
			pollPausedByVisibility = false;
			if (canAutoPoll()) {
				waitForMsg();
			}
		}
	});
}

/*
 * General: Set Poll Interval
 */
function setPollrefresh() {
	// Set pollintervall, if pollrefresh set to 0 disable polling
	if (pollrefresh) {
		pollintervall = parseInt(pollrefresh, 10) * 1000;
		if (pollintervall > 99000) pollintervall == 99000;
		if (!nostorage) {
			var savedInterval = parseInt(sessionStorage.pollintervall, 10);
			if (savedInterval >= 1000 && savedInterval <= 99000) pollintervall = savedInterval;
			else sessionStorage.pollintervall = pollintervall;
			if (sessionStorage.polling == 1) polling = 1;
		}
	}
}

// static for paranoid Browsers
var nostorage = 0;

/*
 * General: Start Polling
 */
$(document).ready(function () {

	try {
		if (!localStorage) {
			nostorage = 1;
			// remove whole filter block - makes no sense
			// without saving
			$('#regex').remove();
		}
	} catch(err){
		nostorage = 1;
		$('#regex').remove();
	}

	// set default to nothing excluded
	poll_excluded = '';

	// help wiki links
	/*if (typeof ncamconf != "undefined") {
		var language = $('meta[http-equiv="language"]').attr("content");
		var wikihref = "http://www.lonasdigital.com/wiki/NCam/" + language + "/Config/ncam." + ncamconf + "#";
		$("form table a").click(function () {
			if (!$(this).attr("href") && !$(this).attr("name")) {
				var parm = $(this).data('p') || $(this).parent().find("input,select,textarea").attr('name') || $(this).parent().next().find("input,select,textarea").attr('name');
				if (parm) {
					window.open(wikihref + parm);
				}
			}
		});
	}*/

	// Title
	var pagename = (typeof page != 'undefined' ? page : $(location).attr('pathname').replace(/.*\/|\.[^.]*$/g, ''));
	$(document).attr('title', $(document).attr('title') + ' (' + pagename[0].toUpperCase() + pagename.slice(1) + ')');

	if (typeof page != 'undefined') {

		switch (page) {

		case 'livelog':

			var saved_regex = !nostorage ? localStorage.MAX_SEARCH_PATTERN : null;
			MAX_SEARCH_PATTERN = parseInt(saved_regex ? saved_regex : MAX_SEARCH_PATTERN, 10) || 10;
			$('<LI style="display:none;"><span class="colorPicker_def_color"></span><span class="colorPicker_def_fcolor"></span></LI>').insertBefore(".regexdata_save");
			
			var beep_disabled = ' disabled="disabled" title="Not supported by your browser"';
			var contextClass = (window.AudioContext || window.webkitAudioContext || window.mozAudioContext || window.oAudioContext || window.msAudioContext);
			if (contextClass) { beep_disabled = ''; }

			for (var i = 1; i < MAX_SEARCH_PATTERN + 1; i++) {

				var prefix = "0";
				if ( i > 9 ) { prefix = ""; }

				$('<LI class="regex" id="regexrow' + i + '">Search' + prefix + i + ': <input type="text" name="regex' + i + '" class="regexinput" ID="regex' + i + '" value=""> Found only: <input type="checkbox" id="whitelisted' + i + '"><label></label> Hide: <input type="checkbox" id="hidden' + i + '"><label></label> Back Color: <input size="7" maxlength="7" type="text" name="color' + i + '" class="colorinput" ID="color' + i + '" value=""> Color: <input size="7" maxlength="7" type="text" name="fcolor' + i + '" class="colorinput" ID="fcolor' + i + '" value=""> Beep: <input type="checkbox" id="beep' + i + '"' + beep_disabled +'><label></label></LI>').insertBefore(".regexdata_save");
			}

			if (!nostorage) {
				for (var i = 1; i < MAX_SEARCH_PATTERN + 1; i++) {
					var pattern = localStorage['regex' + i];
					var color = localStorage['color' + i];
					var fcolor = localStorage['fcolor' + i];
					$('#regex' + i).val(pattern ? pattern : '');
					$('#color' + i).val(color ? color : $('.colorPicker_def_color').css('color'));
					$('#fcolor' + i).val(fcolor ? fcolor : $('.colorPicker_def_fcolor').css('color'));
					$('#color' + i).colorPicker();
					$('#fcolor' + i).colorPicker();
					$('#whitelisted' + i).prop('checked', localStorage['whitelisted' + i] == '1' ? true : false);
					$('#hidden' + i).prop('checked', localStorage['hidden' + i] == '1' ? true : false);
					$('#beep' + i).prop('checked', localStorage['beep' + i] == '1' ? true : false);
				}
			}
			$(document).on('click.livelogbeep keydown.livelogbeep', function () {
				if (!beep.isRunning() && $('#regexdatainput input[id^="beep"]:checked').length > 0) {
					beep.unlock();
				}
			});
			waitForMsg();

			break;

		case 'status':

			$(".status tbody:empty").hide();
			$("#chart").hide();
			if (!nostorage) {
				if (localStorage.loi == 'Login*') {
					$("#onlineidle")
						.text('Login*')
						.css('cursor','pointer')
						.attr('title', 'Online & Idle info (click to switch)');
				} else {
					$("#onlineidle")
						.text('Online & Idle*')
						.css('cursor','pointer')
						.attr('title', 'Login info (click to switch)');
				}
			}
			break;

		default:
			//do nothing

			break;
		}

		// if pollrefresh set to 0 hide pollselector
		setPollrefresh();
		if (pollrefresh) {
			if (polling) {
				$(":text[name='pintervall']").val('--');
				$('#polling').attr('class','pollingdisabled');
				$('#inc, #dec').attr('disabled','disabled');
			} else {
				$(":text[name='pintervall']").val(pollintervall / 1000);
				$('#polling').attr('class','pollingenabled');
				$('#inc, #dec').removeAttr('disabled');
				waitForMsg();
			}
			$("#poll").show();
		}
	}
});

function decodeVideoguardEMM(text, target, addHideButton) {

	text = text.trim();

	var bytes = text.replace(/[^A-Fa-f0-9]/g, "").toUpperCase().match(/.{1,2}/g) || [];
	var html = '';

	if (addHideButton) {
		html += '<p><input type="button" value="Hide" title="Hide" onclick="$(\'' + target + '\').css(\'display\', \'none\');" /></p><br/>';
	}

	var AddTextType = {"data":"Data", "length":"Length", "type":"Type", "emmType":"EMM-Type", "encryptionType":"Encryption Type",
	 "keyIndex":"Key-Index", "keyIndex2":"Key-Index2", "fixedValue":"Fixed Value", "pairingDevice":"Pairing Device", "date":"Date",
	 "checksum":"Checksum", "emmStartMarker":"EMM Marker", "cardSerial":"Serial Number (Smartcard)",
	 "boxSerial":"Serial Number (Receiver)", "emmEndMarker":"Sub-EMM End", "rest":"rest ????",
	 "cardEmmLength":"Card EMM Length", "cardNanoLength":"Card Nano Length", "irdEmmLength":"IRD EMM Length",
	 "filterSectionLength":"Filter Section Length", "irdNanoLength":"IRD Nano Length", "cardNanoType":"Card Nano Type",
	 "irdNanoType":"IRD Nano Type", "filterNanoType":"Filter Nano Type", "cardGroupSerial":"Serial Number (Card Group)",
	 "mpegSectionLength":"EMM Length", "irdEmmChecksum":"IRD EMM Checksum", "pairingdeviceCount":"Pairing Device Count"};

	function addText(count, color, text, parm) {

		html += '<font style="color: ' + color + '"><b>';

		var ret = '';
		for (var i = 0; i < count; i++) {
			var v = bytes.shift();
			if (typeof v === 'undefined') {
				v = 'XX';
			}
			html += v + ' ';
			ret += v;
			if (((i + 1) % 16) == 0) {
				html += '<br/>';
			}
		}

		switch (text) {
			case AddTextType.emmStartMarker:
				if(ret.substring(2) == '00') {
					text += " (cccam)";
				}
				break;

			case AddTextType.mpegSectionLength:
				var len = ((parseInt(parm, 16) << 8) + parseInt(ret, 16)) & 0x0FFF;
				text += ' - <b>' + len + '</b>';

				if (bytes.length >= len) {
					text += ' - <font style="color:#009900"><b>OK (' + bytes.length + ')</b></font>';
				} else {
					text += ' - <font style="color:#F00000"><b>FAIL (' + bytes.length + ')</b></font>';
				}
				ret = len;
				break;

			case AddTextType.length:
			case AddTextType.cardEmmLength:
			case AddTextType.cardNanoLength:
			case AddTextType.irdEmmLength:
			case AddTextType.filterSectionLength:
			case AddTextType.irdNanoLength:

				var len = parseInt(ret, 16);
				text += ' - <b>' + len + '</b>';

				if (bytes.length >= len) {
					text += ' - <font style="color:#009900"><b>OK (' + bytes.length + ')</b></font>';
				} else {
					text += ' - <font style="color:#F00000"><b>FAIL (' + bytes.length + ')</b></font>';
				}
				ret = len;
				break;
			case AddTextType.type:

				var type = parseInt(ret, 16) & 0xC0;
				var subEmmCount = ((parseInt(ret, 16) & 0x30) >> 4) + 1;

				if (type == 0x40) {
					text += ' - <b>unique</b> EMM For Smartcard';
				}
				else if (type == 0xC0) {
					text += ' - <b>unique</b> EMM For Receiver/CAM';
				}
				else if (type == 0x80) {
					text += ' - <b>shared</b> EMM For Smartcard';
				}
				else {
					text += ' - <b>global</b> EMM';
				}

				text += ' (' + subEmmCount + ' Sub EMMs)';

				break;

			case AddTextType.emmType:
				switch (ret) {
					case '02':
						text += ' - <b>Default</b>';
						break;
					case '07':
						text += ' - <b>With Filter Nanos</b>';
						break;
					default:
						text += ' - <b>unknown</b>';
						break;
				}
				break;

			case AddTextType.encryptionType:
				switch (ret) {
					case '44':
						text += ' - <b>User-Encryption</b>';
						break;
					case '60':
						text += ' - <b>System-Encryption</b>';
						break;
					case '40':
						text += ' - <b>System-Encryption</b>';
						break;
					default:
						text += ' - <b>unknown</b>';
						break;
				}

				break;

			case AddTextType.cardNanoType:
				switch (ret) {
					case '01':
						text += ' - <b>Set date</b>';
						break;
					case '90':
						text += ' - <b>Encrypted Nano</b>';
						break;
					case '41':
						text += ' - <b>Add a ChID</b>';
						break;
					case '42':
						text += ' - <b>Delete a ChID</b>';
						break;
					default:
						text += ' - <b>unknown</b>';
						break;
				}
				break;

			case AddTextType.irdNanoType:
				switch (ret) {
					case '02':
						text += ' - <b>Set Date/Time</b>';
						break;
					case '07':
					case '08':
						text += ' - <b>Download Firmware</b>';
						break;
					case '2B':
						text += ' - <b>Pairing Data</b>';
						break;
					default:
						text += ' - <b>unknown</b>';
						break;
				}
				break;

			case AddTextType.filterNanoType:
				switch (ret) {
					case '30':
						text += ' - <b>Always Valid</b>';
						break;
					case '31':
						text += ' - <b>Card Address</b>';
						break;
					default:
						text += ' - <b>unknown</b>';
						break;
				}
				break;

			case AddTextType.keyIndex:

				if (!isV13V14V15) {
					text += ' - <b>' + ret + '</b>';
				}

				switch (ret) {
					case '01':
						text += ' - <b>V13</b>';
						break;
					case '02':
						text += ' - <b>V14</b>';
						break;
					case '03':
						text += ' - <b>V15</b>';
						break;
					default:
						text += ' - <b>unknown</b>';
						break;
				}

				break;
			case AddTextType.keyIndex2:
				text += ' - <b>unknown</b>';
				break;
			case AddTextType.fixedValue:
				if (ret == parm) {
					text += ' - <font style="color:#009900"><b>OK</b></font>';
				} else {
					text += ' - <font style="color:#F00000"><b>FAIL (' + parm + ')</b></font>';
				}
				break;
			case AddTextType.pairingDevice:
				switch (ret) {
					default: text += ' - <b>Device ' + ret + '</b>';
					break;
				}
				break;
			case AddTextType.date:
				var b = ret.replace(/[^A-Fa-f0-9]/g, "").match(/.{1,2}/g) || [];
				var bin = parseInt(b[2] + b[3], 16);
				var time = {};
				time.s = ((bin & 0x1F) * 2);
				bin = bin >>> 5;
				time.m = (bin & 0x3F);
				bin = bin >>> 6;
				time.h = (bin & 0x1F);
				bin = bin >>> 5;

				bin = parseInt(b[0] + b[1], 16);
				var date = {};
				date.d = (bin & 0xFF);
				bin = bin >>> 8;
				date.m = (bin & 0xFF);
				bin = bin >>> 8;

				date.y = parseInt(date.m / 12) + 2004;
				date.m -= (((date.y - 2004) * 12) - 1);

				text += ' - <b>' + date.d + '.' + date.m + '.' + date.y + '</b>';
				text += ' <b>' + time.h + ':' + time.m + ':' + time.s + ' UTC</b>';
				break;
			case AddTextType.checksum:
			case AddTextType.irdEmmChecksum:
				var checksumData = parseInt(ret, 16);
				var checksum = 0x00;

				for(var i = 0; i < parm.length; i++) {
					checksum += parseInt(parm[i], 16);
					checksum &= 0xFF;
				}

				if (checksumData == checksum) {
					text += ' - <font style="color:#009900"><b>OK</b></font>';
				} else {
					text += ' - <font style="color:#F00000"><b>FAIL (' + checksum.toString(16).toUpperCase() + ')</b></font>';
				}

				break;
		}

		html += '</b></font> - ' + text + '<br/>';
		return ret;
	}

	function ReadSingleCardEMM() {
		var cardEmmLength = addText(1, '#00F', AddTextType.cardEmmLength);
		var remainingDataLength = cardEmmLength;

		while (remainingDataLength > 0 && bytes.length) {
			var cardNanoType = addText(1, '#008000', AddTextType.cardNanoType);

			var fixedSizeNanos = {
				"01": 0x04,
				"09": 0x03,
				"10": 0x02,
				"19": 0x01,
				"1E": 0x08,
				"24": 0x00,
				"25": 0x00,
				"27": 0x0D,
				"2B": 0x02,//0x03
				"2D": 0x04,
				"30": 0x00,
				"31": 0x04,//0x03
				"32": 0x03,
				"33": 0x23,
				"3D": 0x02,
				"3E": 0x00,
				"41": 0x05,
				"42": 0x02,
				"44": 0x04,
				"4E": 0x04,
				"7A": 0x02,

				"02": 0x01,
				"03": 0x03,
				"04": 0x00,
				"48": 0x00,
				"C0": 0x00,

			};

			if (fixedSizeNanos[cardNanoType] != undefined) {

				if (cardNanoType == "01") {
					addText(4, '#00A0A0', AddTextType.date);
				}
				else {
					addText(fixedSizeNanos[irdNanoType], '#000', AddTextType.data);
				}
				remainingDataLength -= fixedSizeNanos[cardNanoType] + 1;
			}
			else {
				var cardNanoLength = addText(1, '#00F', AddTextType.cardNanoLength);

				if (cardNanoType == "90") {
					var encryptionType = addText(1, '#b22222', AddTextType.encryptionType);
					switch (encryptionType) {
						case '40':
						case '44':
						case '60':
							addText(1, '#b22222', AddTextType.keyIndex);
							addText((cardNanoLength - 2), '#000', AddTextType.data);

							break;
						default:
							addText(1, '#b22222', AddTextType.keyIndex2);
							addText((cardNanoLength - 2), '#000', AddTextType.data);
							break;
					}
				}
				else {
					addText(cardNanoLength, '#000', AddTextType.data);
				}

				remainingDataLength -= cardNanoLength + 2;
			}

		}

	}

	function ReadIrdNano() {

	var irdNanoType = addText(1, '#008000', AddTextType.irdNanoType);

	var fixedSizeNanos = {
		"02": 0x04,
	};

	if (fixedSizeNanos[irdNanoType] != undefined) {

		if (irdNanoType == "02") {
			addText(4, '#00A0A0', AddTextType.date);
		}
		else {
			addText(fixedSizeNanos[cardNanoType], '#000', AddTextType.data);
		}
		return fixedSizeNanos[irdNanoType] + 1;
	}
	else {
		var irdNanoLength = addText(1, '#00F', AddTextType.irdNanoLength);

		switch (irdNanoType) {
			case '2B':
				addText(1, '#000', AddTextType.pairingdeviceCount);

				var remainingDataLengthNano = irdNanoLength - 1;
				while (remainingDataLengthNano > 0 && bytes.length) {
					var startLength = bytes.length;
					addText(1, '#E000E0', AddTextType.pairingDevice);
					addText(4, '#cc7000', AddTextType.boxSerial);
					ReadSingleCardEMM();
					remainingDataLengthNano -= startLength - bytes.length;
				}
				break;

			default:
				addText(irdNanoLength, '#000', AddTextType.data);
				break;
		}

		return irdNanoLength + 2;
	}
}

	// ----------------------------------------------------------------------
	// ----------------------------------------------------------------------
	// ----------------------------------------------------------------------

	var partOfLength = bytes[1];
	addText(2, '#000', AddTextType.emmStartMarker);
	addText(1, '#00F', AddTextType.mpegSectionLength, partOfLength);

	var filterByte = parseInt(addText(1, '#199a8d', AddTextType.type), 16);
	var type = filterByte & 0xC0;
	var subEmmCount = ((filterByte & 0x30) >> 4) + 1;

	if(partOfLength != 0) { // partOfLength == 0 for emms by cccam clients, these do not have the serials part
		for(var i = 0; i < subEmmCount; i++) {
			if (type == 0x40) { // unique: card
				addText(4, '#cc7000', AddTextType.cardSerial);
			} else if (type == 0xC0) { // unique: receiver/cam
				addText(4, '#cc7000', AddTextType.boxSerial);
			} else if (type == 0x80) { // shared: card group
				addText(3, '#cc7000', AddTextType.cardGroupSerial);
				addText(1, '#000', AddTextType.fixedValue, '01');
			}
		}
	}

	while (bytes.length) {
		var emmtype = addText(1, '#008000', AddTextType.emmType);

		var irdEmmLength = addText(1, '#00F', AddTextType.irdEmmLength);
		var checksumData = {};

		if (irdEmmLength > 0) {
			checksumData = bytes.slice(0, irdEmmLength - 1);
			checksumData.unshift(irdEmmLength.toString(16));
			checksumData.unshift(emmtype);
		}

		if (irdEmmLength > 0) {
			switch (emmtype) {
				case '02':

					var remainingDataLength = irdEmmLength - 1;
					while(remainingDataLength > 0 && bytes.length) {
						remainingDataLength -= ReadIrdNano();
					}
					break;

				case '07':
					var filterSectionLength = addText(1, '#00F', AddTextType.filterSectionLength);
					var remainingDataLength = filterSectionLength;

					while (remainingDataLength > 0 && bytes.length) {
						var filterNano = addText(1, '#008000', AddTextType.filterNanoType);
						switch (filterNano) {
							case '30':
								remainingDataLength -= 1;
								break;

							case '31':
								addText(4, '#cc7000', AddTextType.cardSerial);
								remainingDataLength -= 5;
								break;

							default:
								addText(remainingDataLength - 1, '#000', AddTextType.data);
								remainingDataLength = 0;
								break;
						}
					}

					var remainingDataLength = irdEmmLength - 1 - filterSectionLength - 1;
					while(remainingDataLength > 0 && bytes.length) {
						remainingDataLength -= ReadIrdNano();
					}
					break;

				default:
					addText(irdEmmLength - 1, '#000', AddTextType.data);
					break;
			}

			addText(1, '#800080', AddTextType.irdEmmChecksum, checksumData);
		}

		ReadSingleCardEMM();
	}

	$(target).html(html);
}

/**
 * Really Simple Color Picker in jQuery
 *
 * Licensed under the MIT (MIT-LICENSE.txt) licenses.
 *
 * Copyright (c) 2008-2012
 * Lakshan Perera (www.laktek.com) & Daniel Lacy (daniellacy.com)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 */
(function (e) {
	var t, n, r = 0,
		i = {
			control: e('<div class="colorPicker-picker">&nbsp;</div>'),
			palette: e('<div id="colorPicker_palette" class="colorPicker-palette" />'),
			swatch: e('<div class="colorPicker-swatch">&nbsp;</div>'),
			hexLabel: e('<label for="colorPicker_hex">Hex</label>'),
			hexField: e('<input type="text" id="colorPicker_hex" />')
		},
		s = "transparent",
		o;
	e.fn.colorPicker = function (t) {
		return this.each(function () {
			var n = e(this),
				o = e.extend({}, e.fn.colorPicker.defaults, t),
				u = e.fn.colorPicker.toHex(n.val().length > 0 ? n.val() : o.pickerDefault),
				a = i.control.clone(),
				f = i.palette.clone().attr("id", "colorPicker_palette-" + r),
				l = i.hexLabel.clone(),
				c = i.hexField.clone(),
				h = f[0].id,
				p, d;
			e.each(o.colors, function (t) {
				p = i.swatch.clone();
				if (o.colors[t] === s) {
					p.addClass(s).text("X");
					e.fn.colorPicker.bindPalette(c, p, s)
				} else {
					p.css("background-color", "#" + this);
					e.fn.colorPicker.bindPalette(c, p)
				}
				p.appendTo(f)
			});
			l.attr("for", "colorPicker_hex-" + r);
			c.attr({
				id: "colorPicker_hex-" + r,
				value: u
			});
			c.bind("keydown", function (t) {
				if (t.keyCode === 13) {
					var r = e.fn.colorPicker.toHex(e(this).val());
					e.fn.colorPicker.changeColor(r ? r : n.val())
				}
				if (t.keyCode === 27) {
					e.fn.colorPicker.hidePalette()
				}
			});
			c.bind("keyup", function (t) {
				var r = e.fn.colorPicker.toHex(e(t.target).val());
				e.fn.colorPicker.previewColor(r ? r : n.val())
			});
			c.bind("blur", function (t) {
				var r = e.fn.colorPicker.toHex(e(this).val());
				e.fn.colorPicker.changeColor(r ? r : n.val())
			});
			e('<div class="colorPicker_hexWrap" />').append(l).appendTo(f);
			f.find(".colorPicker_hexWrap").append(c);
			if (o.showHexField === false) {
				c.hide();
				l.hide()
			}
			e("body").append(f);
			f.hide();
			n.data("paletteId", h);
			a.css("background-color", u);
			a.bind("click", function () {
				if (n.is(":not(:disabled)")) {
					e.fn.colorPicker.togglePalette(e("#" + h), e(this))
				}
			});
			if (t && t.onColorChange) {
				a.data("onColorChange", t.onColorChange)
			} else {
				a.data("onColorChange", function () {})
			} if (d = n.data("text")) a.html(d);
			n.after(a);
			n.bind("change", function () {
				n.next(".colorPicker-picker").css("background-color", e.fn.colorPicker.toHex(e(this).val()))
			});
			n.val(u);
			if (n[0].tagName.toLowerCase() === "input") {
				try {
					n.attr("type", "hidden")
				} catch (v) {
					n.css("visibility", "hidden").css("position", "absolute")
				}
			} else {
				n.hide()
			}
			r++
		})
	};
	e.extend(true, e.fn.colorPicker, {
		toHex: function (e) {
			var hex = e.match(/^#?([0-9A-F]{3}|[0-9A-F]{6})$/i);
			if (hex && hex[0] === e) {
				return "#" + hex[1]
			}
			var rgb = e.match(/^rgb\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*\)$/);
			if (!rgb || rgb[0] !== e) {
				return false
			}
			var channels = [parseInt(rgb[1], 10), parseInt(rgb[2], 10), parseInt(rgb[3], 10)],
				hexColor = "#";
			for (var channel = 0; channel < channels.length; channel++) {
				if (channels[channel] > 255) {
					return false
				}
				var hexChannel = channels[channel].toString(16);
				hexColor += hexChannel.length < 2 ? "0" + hexChannel : hexChannel;
			}
			return hexColor
		},
		checkMouse: function (r, i) {
			var s = n,
				o = e(r.target).parents("#" + s.attr("id")).length;
			if (r.target === e(s)[0] || r.target === t[0] || o > 0) {
				return
			}
			e.fn.colorPicker.hidePalette()
		},
		hidePalette: function () {
			e(document).unbind("mousedown", e.fn.colorPicker.checkMouse);
			e(".colorPicker-palette").hide()
		},
		showPalette: function (n) {
			var r = t.prev("input").val();
			n.css({
				top: t.offset().top + t.outerHeight(),
				left: t.offset().left
			});
			e("#color_value").val(r);
			n.show();
			e(document).bind("mousedown", e.fn.colorPicker.checkMouse)
		},
		togglePalette: function (r, i) {
			if (i) {
				t = i
			}
			n = r;
			if (n.is(":visible")) {
				e.fn.colorPicker.hidePalette()
			} else {
				e.fn.colorPicker.showPalette(r)
			}
		},
		changeColor: function (n) {
			t.css("background-color", n);
			t.prev("input").val(n).change();
			e.fn.colorPicker.hidePalette();
			t.data("onColorChange").call(t, e(t).prev("input").attr("id"), n)
		},
		previewColor: function (e) {
			t.css("background-color", e)
		},
		bindPalette: function (n, r, i) {
			i = i ? i : e.fn.colorPicker.toHex(r.css("background-color"));
			r.bind({
				click: function (t) {
					o = i;
					e.fn.colorPicker.changeColor(i)
				},
				mouseover: function (t) {
					o = n.val();
					e(this).css("border-color", "#598FEF");
					n.val(i);
					e.fn.colorPicker.previewColor(i)
				},
				mouseout: function (r) {
					e(this).css("border-color", "#000");
					n.val(t.css("background-color"));
					n.val(o);
					e.fn.colorPicker.previewColor(o)
				}
			})
		}
	});
	e.fn.colorPicker.defaults = {
		pickerDefault: "FFFFFF",
		colors: ["000000", "993300", "333300", "000080", "333399", "333333", "800000", "FF6600", "808000", "008000", "008080", "0000FF", "666699", "808080", "FF0000", "FF9900", "99CC00", "339966", "33CCCC", "3366FF", "800080", "999999", "FF00FF", "FFCC00", "FFFF00", "00FF00", "00FFFF", "00CCFF", "993366", "C0C0C0", "FF99CC", "FFCC99", "FFFF99", "CCFFFF", "99CCFF", "FFFFFF"],
		addColors: [],
		showHexField: true
	}
})(jQuery);
/**
 * Stupid jQuery Table Sort
 * Copyright (c) 2012 Joseph McCullough
 * https://github.com/joequery/Stupid-Table-Plugin#readme
 */
(function (e) {
	e.fn.stupidtable = function (t) {
		return this.each(function () {
			var n = e(this);
			t = t || {};
			t = e.extend({}, e.fn.stupidtable.default_sort_fns, t);
			n.on("click.stupidtable", "th", function () {
				var r = e(this);
				var i = 0;
				var s = e.fn.stupidtable.dir;
				n.find("#headline > th").slice(0, r.index()).each(function () {
					var t = e(this).attr("colspan") || 1;
					i += parseInt(t, 10)
				});
				var o = r.data("sort-default") || s.ASC;
				if (r.data("sort-dir")) o = r.data("sort-dir") === s.ASC ? s.DESC : s.ASC;
				var u = r.data("sort") || null;
				if (u === null) {
					return
				}
				n.trigger("beforetablesort", {
					column: i,
					direction: o
				});
				n.css("display");
				setTimeout(function () {
					var a = [];
					var f = t[u];
					var l = n.children("tbody").children("tr");
					l.each(function (t, n) {
						var r = e(n).children().eq(i);
						var s = r.data("sort-value");
						var o = typeof s !== "undefined" ? s : r.text();
						a.push([o, n])
					});
					a.sort(function (e, t) {
						return f(e[0], t[0], o)
					});
					if (o != s.ASC) a.reverse();
					l = e.map(a, function (e) {
						return e[1]
					});
					n.children("tbody").append(l);
					n.find("th.sorting-desc, th.sorting-asc").data("sort-dir", null).removeClass("sorting-desc sorting-asc").addClass("sortable");
					r.data("sort-dir", o).removeClass("sortable").addClass("sorting-" + o);
					n.find('tr').find('td.td-sorting').removeClass('td-sorting');
					n.find('tbody tr').each(function () {
						e(this).children('td').eq(i).addClass('td-sorting');
					});
					n.trigger("aftertablesort", {
						column: i,
						direction: o
					});
					n.css("display")
				}, 10)
			})
		})
	};
	e.fn.stupidtable.dir = {
		ASC: "asc",
		DESC: "desc"
	};
	var convert_locale = function (c) {
		if (c == "") return 0;
		if(locale_decpoint == ",") {
			c = c.toString().replace( /\./g,"" ).replace( /,/,"." );
		}else if(locale_decpoint == "."){
			c = c.toString().replace( /,/g,"" );
		}
		return(c);
	}
	var expandIpv6 = function (ip) {
		var parts = ip.split('::');
		var head = parts[0] ? parts[0].split(':') : [];
		var tail = (parts.length > 1 && parts[1]) ? parts[1].split(':') : [];
		var missing = Math.max(0, 8 - head.length - tail.length);
		var groups = head.slice();
		for (var m = 0; m < missing; m++) groups.push('0');
		groups = groups.concat(tail);
		var out = '';
		for (var g = 0; g < 8; g++) {
			var hex = (groups[g] || '0');
			while (hex.length < 4) hex = '0' + hex;
			out += hex.toLowerCase();
		}
		return out;
	};
	var ipSortKey = function (addr, s) {
		var str = (addr == null ? '' : String(addr)).trim();
		if (str === '') return (s == "asc") ? 'z' : '0';
		if (str.indexOf(':') !== -1) {
			return '6:' + expandIpv6(str);
		}
		var d = str.split('.');
		if (d.length === 4) {
			var num = ((((((+d[0]) * 256) + (+d[1])) * 256) + (+d[2])) * 256) + (+d[3]);
			if (!isNaN(num)) {
				var hex4 = num.toString(16);
				while (hex4.length < 8) hex4 = '0' + hex4;
				return '4:' + hex4;
			}
		}
		return '9:' + str.toLowerCase();
	};
	e.fn.stupidtable.default_sort_fns = {
		"int": function (e, t, s) {
			return parseInt(convert_locale(e), 10) - parseInt(convert_locale(t), 10)
		},
		"float": function (e, t, s) {
			return parseFloat(convert_locale(e)) - parseFloat(convert_locale(t))
		},
		"ip": function (a, b, s) {
			var aIP = ipSortKey(a, s);
			var bIP = ipSortKey(b, s);
			if (aIP < bIP) return -1;
			if (aIP > bIP) return 1;
			return 0;
		},
		"string": function (e, t, s) {
			if (e == "" && s == "asc") return +1;
			if (t == "" && s == "asc") return -1;
			if (e < t) return -1;
			if (e > t) return +1;
			return 0
		},
		"string-ins": function (e, t, s) {
			e = e.toString().toLowerCase();
			t = t.toString().toLowerCase();
			if (e == "" && s == "asc") return +1;
			if (t == "" && s == "asc") return -1;
			if (e < t) return -1;
			if (e > t) return +1;
			return 0
		}
	}
})(jQuery)

// Create Base64 Object
var Base64={_keyStr:"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=",encode:function(e){var t="";var n,r,i,s,o,u,a;var f=0;e=Base64._utf8_encode(e);while(f<e.length){n=e.charCodeAt(f++);r=e.charCodeAt(f++);i=e.charCodeAt(f++);s=n>>2;o=(n&3)<<4|r>>4;u=(r&15)<<2|i>>6;a=i&63;if(isNaN(r)){u=a=64}else if(isNaN(i)){a=64}t=t+this._keyStr.charAt(s)+this._keyStr.charAt(o)+this._keyStr.charAt(u)+this._keyStr.charAt(a)}return t},decode:function(e){var t="";var n,r,i;var s,o,u,a;var f=0;e=e.replace(/[^A-Za-z0-9\+\/\=]/g,"");while(f<e.length){s=this._keyStr.indexOf(e.charAt(f++));o=this._keyStr.indexOf(e.charAt(f++));u=this._keyStr.indexOf(e.charAt(f++));a=this._keyStr.indexOf(e.charAt(f++));n=s<<2|o>>4;r=(o&15)<<4|u>>2;i=(u&3)<<6|a;t=t+String.fromCharCode(n);if(u!=64){t=t+String.fromCharCode(r)}if(a!=64){t=t+String.fromCharCode(i)}}t=Base64._utf8_decode(t);return t},_utf8_encode:function(e){e=e.replace(/\r\n/g,"\n");var t="";for(var n=0;n<e.length;n++){var r=e.charCodeAt(n);if(r<128){t+=String.fromCharCode(r)}else if(r>127&&r<2048){t+=String.fromCharCode(r>>6|192);t+=String.fromCharCode(r&63|128)}else{t+=String.fromCharCode(r>>12|224);t+=String.fromCharCode(r>>6&63|128);t+=String.fromCharCode(r&63|128)}}return t},_utf8_decode:function(e){var t="";var n=0;var r=c1=c2=0;while(n<e.length){r=e.charCodeAt(n);if(r<128){t+=String.fromCharCode(r);n++}else if(r>191&&r<224){c2=e.charCodeAt(n+1);t+=String.fromCharCode((r&31)<<6|c2&63);n+=2}else{c2=e.charCodeAt(n+1);c3=e.charCodeAt(n+2);t+=String.fromCharCode((r&15)<<12|(c2&63)<<6|c3&63);n+=3}}return t}}
